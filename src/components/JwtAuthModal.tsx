import React, { useState } from 'react';
import { Key, ShieldCheck, RefreshCw, UserCheck, Lock } from 'lucide-react';
import { ModalShell } from './ui/ModalShell';
import { ModalHeader } from './ui/ModalHeader';
import { CopyButton } from './ui/CopyButton';

interface JwtAuthModalProps {
  currentRole: 'ROLE_ADMIN' | 'ROLE_ANALYST' | 'ROLE_AUDITOR';
  onRoleChange: (role: 'ROLE_ADMIN' | 'ROLE_ANALYST' | 'ROLE_AUDITOR') => void;
  onClose: () => void;
}

export const JwtAuthModal: React.FC<JwtAuthModalProps> = ({
  currentRole,
  onRoleChange,
  onClose,
}) => {
  const [tokenRotated, setTokenRotated] = useState(false);

  // Encode a JSON payload as a base64url segment so the demo token is a valid,
  // decodable JWT that mirrors the actively selected RBAC role.
  const encodeSegment = (payload: Record<string, unknown>): string =>
    btoa(JSON.stringify(payload))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');

  const sampleJwtAccess = [
    encodeSegment({ alg: 'HS256', typ: 'JWT' }),
    encodeSegment({
      sub: 'analyst_sec_admin',
      name: 'Afzal Shaik',
      roles: [currentRole],
      iat: 1720000000,
      exp: 1720003600,
    }),
    's7x_W8e3kL9m2P1Q8R3t4U5v6W7x8Y9z0A1B2C3D4E5',
  ].join('.');

  const sampleJwtRefresh = [
    encodeSegment({ alg: 'HS256', typ: 'JWT' }),
    encodeSegment({
      sub: 'analyst_sec_admin',
      tokenType: 'REFRESH',
      iat: 1720000000,
      exp: 1720604800,
    }),
    'k9L8M7N6P5Q4R3S2T1U0V9W8X7Y6Z5A4B3C2D1E0',
  ].join('.');

  const bcryptHash = `$2a$12$e8xK2P1m9L0v3Q8R7t6U5.W4X3Y2Z1A0B9C8D7E6F5G4H3I2J1K0L`;

  const handleRefreshToken = () => {
    setTokenRotated(true);
    setTimeout(() => setTokenRotated(false), 1500);
  };

  const roleCards: {
    role: JwtAuthModalProps['currentRole'];
    icon: React.ReactNode;
    description: string;
    activeClassName: string;
  }[] = [
    {
      role: 'ROLE_ADMIN',
      icon: <ShieldCheck className="w-4 h-4 text-blue-400" />,
      description: 'Full permissions (IP Block, Rules, Ingestion)',
      activeClassName: 'bg-blue-600/20 border-blue-500 text-blue-300 font-bold shadow',
    },
    {
      role: 'ROLE_ANALYST',
      icon: <UserCheck className="w-4 h-4 text-amber-400" />,
      description: 'Read/Write triage notes, AI analysis & Replay',
      activeClassName: 'bg-amber-600/20 border-amber-500 text-amber-300 font-bold shadow',
    },
    {
      role: 'ROLE_AUDITOR',
      icon: <Lock className="w-4 h-4 text-emerald-400" />,
      description: 'Read-only view for SOC compliance audits',
      activeClassName: 'bg-emerald-600/20 border-emerald-500 text-emerald-300 font-bold shadow',
    },
  ];

  return (
    <ModalShell
      onClose={onClose}
      labelledBy="jwt-modal-title"
      size="lg"
      panelClassName="font-mono space-y-4"
    >
      <ModalHeader
        id="jwt-modal-title"
        icon={<Key className="w-5 h-5" />}
        title="JWT Authentication & Role-Based Access Control (RBAC)"
        subtitle="Spring Security 6 Stateless JWT Bearer Token & BCrypt Password Encryption"
        onClose={onClose}
        closeLabel="Close authentication modal"
      />

      {/* Modal Body */}
      <div className="p-6 space-y-5 text-xs">
        {/* Active Role Selector */}
        <div className="space-y-2">
          <span className="text-[10px] text-gray-400 uppercase tracking-wider block font-bold">
            1. Select Active Security Role (RBAC)
          </span>
          <div className="grid grid-cols-3 gap-2">
            {roleCards.map((card) => (
              <button
                key={card.role}
                onClick={() => onRoleChange(card.role)}
                className={`p-3 rounded-lg border text-left transition-all ${
                  currentRole === card.role
                    ? card.activeClassName
                    : 'bg-bg border-gray-800 text-gray-400 hover:text-gray-200'
                }`}
              >
                <div className="flex items-center gap-2">
                  {card.icon}
                  <span>{card.role}</span>
                </div>
                <div className="text-[10px] text-gray-500 mt-1 font-sans">
                  {card.description}
                </div>
              </button>
            ))}
          </div>
        </div>

        {/* JWT Bearer Access Token Inspection */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-gray-400 uppercase tracking-wider block font-bold">
              2. Active JWT Access Token (Authorization: Bearer)
            </span>
            <CopyButton
              text={sampleJwtAccess}
              label="Copy Token"
              copiedLabel="Copied"
              className="text-blue-400 hover:underline flex items-center gap-1 text-[10px]"
            />
          </div>
          <div className="bg-bg p-2.5 rounded border border-gray-800 text-[10px] text-blue-300 break-all font-mono">
            {sampleJwtAccess}
          </div>
        </div>

        {/* Refresh Token Rotation */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-gray-400 uppercase tracking-wider block font-bold">
              3. Refresh Token Rotation (7-Day TTL)
            </span>
            <button
              onClick={handleRefreshToken}
              className="text-amber-400 hover:underline flex items-center gap-1 text-[10px]"
            >
              <RefreshCw className={`w-3 h-3 ${tokenRotated ? 'animate-spin' : ''}`} />
              Rotate Token
            </button>
          </div>
          <div className="bg-bg p-2.5 rounded border border-gray-800 text-[10px] text-amber-300 break-all font-mono">
            {sampleJwtRefresh}
          </div>
        </div>

        {/* BCrypt Password Hash */}
        <div className="space-y-1.5">
          <span className="text-[10px] text-gray-400 uppercase tracking-wider block font-bold">
            4. User Password Security (BCrypt rounds=12)
          </span>
          <div className="bg-bg p-2.5 rounded border border-gray-800 text-[10px] text-gray-300 flex items-center justify-between">
            <span>
              Password: <code>••••••••••••</code>
            </span>
            <span className="text-gray-500">
              BCrypt Hash: <code>{bcryptHash}</code>
            </span>
          </div>
        </div>
      </div>

      {/* Footer */}
      <div className="p-4 bg-surface-3 border-t border-gray-800 flex items-center justify-between">
        <span className="text-[11px] text-emerald-400 font-bold flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
          Authenticated User: analyst_sec_admin ({currentRole})
        </span>
        <button
          onClick={onClose}
          className="px-4 py-1.5 bg-blue-600 hover:bg-blue-500 text-white rounded text-xs font-semibold shadow"
        >
          Apply &amp; Close
        </button>
      </div>
    </ModalShell>
  );
};
