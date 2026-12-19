import '@testing-library/jest-dom';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { SeverityBadge } from '@/components/common/SeverityBadge';
import { EmptyState } from '@/components/common/EmptyState';
import { ConfirmDialog } from '@/components/common/ConfirmDialog';
import { Login } from '@/pages/Login';
import { Shield } from 'lucide-react';

describe('KunalShield Frontend Components', () => {
  it('renders SeverityBadge with proper text', () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText('critical')).toBeInTheDocument();
  });

  it('renders EmptyState title and description', () => {
    render(
      <EmptyState
        icon={Shield}
        title="No scans yet"
        description="Run a quick scan to begin."
      />
    );
    expect(screen.getByText('No scans yet')).toBeInTheDocument();
    expect(screen.getByText('Run a quick scan to begin.')).toBeInTheDocument();
  });

  it('renders ConfirmDialog when open is true', () => {
    render(
      <ConfirmDialog
        open={true}
        title="Delete quarantined file?"
        description="Cannot be undone."
        onConfirm={() => {}}
        onCancel={() => {}}
      />
    );
    expect(screen.getByText('Delete quarantined file?')).toBeInTheDocument();
  });

  it('renders Login page with email and password fields', () => {
    render(
      <MemoryRouter>
        <Login />
      </MemoryRouter>
    );
    expect(screen.getByText('KunalShield')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('kunal@example.com')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument();
  });
});
