export interface ConnectedAgentInfo {
  agentId: string;
  socketId: string;
  hostname: string;
  platform: string;
  nodeVersion: string;
  connectedAt: Date;
  lastHeartbeat: Date;
  monitoringActive: boolean;
  monitoredFolders: string[];
}

class AgentRegistry {
  private agents = new Map<string, ConnectedAgentInfo>();

  public register(info: ConnectedAgentInfo): void {
    this.agents.set(info.agentId, info);
  }

  public heartbeat(
    agentId: string,
    patch: Partial<Pick<ConnectedAgentInfo, 'monitoringActive' | 'monitoredFolders'>>
  ): void {
    const existing = this.agents.get(agentId);
    if (!existing) return;
    existing.lastHeartbeat = new Date();
    if (patch.monitoringActive !== undefined) existing.monitoringActive = patch.monitoringActive;
    if (patch.monitoredFolders !== undefined) existing.monitoredFolders = patch.monitoredFolders;
  }

  public unregisterBySocket(socketId: string): ConnectedAgentInfo | null {
    for (const [id, info] of this.agents.entries()) {
      if (info.socketId === socketId) {
        this.agents.delete(id);
        return info;
      }
    }
    return null;
  }

  public list(): ConnectedAgentInfo[] {
    return Array.from(this.agents.values());
  }

  public isAnyConnected(): boolean {
    return this.agents.size > 0;
  }
}

export const agentRegistry = new AgentRegistry();
