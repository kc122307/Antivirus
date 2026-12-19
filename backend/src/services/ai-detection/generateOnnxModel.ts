import fs from 'fs';
import path from 'path';

// Minimal Protobuf wire encoder for ONNX ModelProto (IR v7, Opset 13)
function varint(n: number): Buffer {
  const bytes: number[] = [];
  let v = n >>> 0;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
  return Buffer.from(bytes);
}

function int64Varint(n: number): Buffer {
  // Handle small non-negative ints
  return varint(n);
}

function fieldBytes(fieldNum: number, data: Buffer): Buffer {
  return Buffer.concat([varint((fieldNum << 3) | 2), varint(data.length), data]);
}

function fieldString(fieldNum: number, str: string): Buffer {
  return fieldBytes(fieldNum, Buffer.from(str, 'utf8'));
}

function fieldInt(fieldNum: number, val: number): Buffer {
  return Buffer.concat([varint((fieldNum << 3) | 0), int64Varint(val)]);
}

function encodeTensorProto(name: string, dims: number[], floats: number[]): Buffer {
  const parts: Buffer[] = [];
  for (const d of dims) parts.push(fieldInt(1, d)); // dims
  parts.push(fieldInt(2, 1)); // data_type = FLOAT (1)
  const raw = Buffer.alloc(floats.length * 4);
  floats.forEach((f, i) => raw.writeFloatLE(f, i * 4));
  parts.push(fieldString(8, name)); // name
  parts.push(fieldBytes(9, raw)); // raw_data
  return Buffer.concat(parts);
}

function encodeValueInfo(name: string, dims: number[]): Buffer {
  // TypeProto.Tensor: elem_type=1 (FLOAT), shape=TensorShapeProto
  const shapeDims = dims.map((d) => fieldBytes(1, fieldInt(1, d))); // Dimension.dim_value = d
  const tensorShape = Buffer.concat(shapeDims);
  const tensorType = Buffer.concat([fieldInt(1, 1), fieldBytes(2, tensorShape)]);
  const typeProto = fieldBytes(1, tensorType); // TypeProto.tensor_type
  return Buffer.concat([fieldString(1, name), fieldBytes(2, typeProto)]);
}

function encodeNode(inputs: string[], outputs: string[], opType: string): Buffer {
  const parts: Buffer[] = [];
  for (const inp of inputs) parts.push(fieldString(1, inp));
  for (const out of outputs) parts.push(fieldString(2, out));
  parts.push(fieldString(4, opType));
  return Buffer.concat(parts);
}

export function buildKunalShieldOnnxModel(): Buffer {
  const weights = [
    0.02, // log_file_size
    0.22, // overall_entropy
    0.03, // section_count
    0.28, // max_section_entropy
    0.14, // mean_section_entropy
    0.85, // rwx_section_count
    0.95, // has_packer_section
    0.42, // suspicious_import_count
    -0.04, // imported_dll_count
    0.25, // is_unsigned
    1.15, // extension_spoofed
    -0.35, // printable_ascii_ratio
  ];
  const bias = [-3.1];

  const graphParts: Buffer[] = [
    encodeNode(['features', 'W'], ['matmul_out'], 'MatMul'),
    encodeNode(['matmul_out', 'B'], ['logits'], 'Add'),
    encodeNode(['logits'], ['score'], 'Sigmoid'),
  ].map((n) => fieldBytes(1, n)); // GraphProto.node

  graphParts.push(fieldString(2, 'kunalshield_ember_pe_graph')); // GraphProto.name
  graphParts.push(fieldBytes(5, encodeTensorProto('W', [12, 1], weights))); // initializer W
  graphParts.push(fieldBytes(5, encodeTensorProto('B', [1], bias))); // initializer B
  graphParts.push(fieldBytes(11, encodeValueInfo('features', [1, 12]))); // input
  graphParts.push(fieldBytes(12, encodeValueInfo('score', [1, 1]))); // output

  const graph = Buffer.concat(graphParts);
  const opset = Buffer.concat([fieldString(1, ''), fieldInt(2, 13)]); // OperatorSetIdProto (default domain, v13)

  const model = Buffer.concat([
    fieldInt(1, 7), // ir_version = 7
    fieldString(2, 'KunalShield'), // producer_name
    fieldString(3, '1.0.0'), // producer_version
    fieldBytes(7, graph), // graph
    fieldBytes(8, opset), // opset_import
  ]);

  return model;
}

if (require.main === module) {
  const outDir = path.resolve(process.cwd(), 'data', 'models');
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, 'kunalshield_pe_v1.onnx');
  fs.writeFileSync(outPath, buildKunalShieldOnnxModel());
  console.log(`Generated ONNX model at ${outPath}`);
}
