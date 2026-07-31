import React, { useState } from 'react';
import { Code, Sparkles } from 'lucide-react';
import { LogEvent } from '../types';
import { decodePayloadPipeline, detectSuspiciousTokens } from '../utils/decoder';
import { ModalShell } from './ui/ModalShell';
import { ModalHeader } from './ui/ModalHeader';
import { CopyButton } from './ui/CopyButton';
import { Badge } from './ui/Badge';

interface PayloadInspectorProps {
  event: LogEvent;
  onClose: () => void;
  onAskAi: (event: LogEvent) => void;
}

export const PayloadInspector: React.FC<PayloadInspectorProps> = ({
  event,
  onClose,
  onAskAi,
}) => {
  const rawPayload = event.requestBody || event.queryString || event.uri;
  const decodedResult = decodePayloadPipeline(rawPayload);
  const detectedTokens = detectSuspiciousTokens(rawPayload);

  const [activeLayer, setActiveLayer] = useState<'url' | 'base64' | 'hex'>('url');

  return (
    <ModalShell
      onClose={onClose}
      labelledBy="payload-inspector-title"
      size="lg"
      panelClassName="font-mono flex flex-col max-h-[90vh]"
    >
      <ModalHeader
        id="payload-inspector-title"
        icon={<Code className="w-5 h-5" />}
        title="Payload Inspector & Obfuscation Decoder"
        subtitle="Multi-pass decoding pipeline for obfuscated WAF attack vectors"
        onClose={onClose}
        closeLabel="Close payload inspector"
      />

      {/* Modal Body */}
      <div className="p-6 overflow-y-auto space-y-5">
        {/* Metadata Summary Banner */}
        <div className="p-3 bg-bg border border-gray-800 rounded-lg grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
          <div>
            <span className="text-gray-500 text-[10px] block uppercase">Source IP</span>
            <span className="text-blue-400 font-bold">{event.clientIp}</span>
          </div>
          <div>
            <span className="text-gray-500 text-[10px] block uppercase">Category</span>
            <span className="text-amber-400 font-bold">{event.attackCategory}</span>
          </div>
          <div>
            <span className="text-gray-500 text-[10px] block uppercase">Risk Score</span>
            <span className="text-red-400 font-bold tabular-nums">{event.riskScore}/100</span>
          </div>
          <div>
            <span className="text-gray-500 text-[10px] block uppercase">Method</span>
            <span className="text-gray-200 font-bold">{event.method}</span>
          </div>
        </div>

        {/* Raw Payload Block */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-gray-400 font-semibold uppercase text-[10px]">
              1. Raw Ingested Payload
            </span>
            <CopyButton
              text={rawPayload}
              label="Copy Raw"
              copiedLabel="Copied"
              className="text-blue-400 hover:underline text-[10px] flex items-center gap-1"
            />
          </div>
          <pre className="p-3 bg-bg border border-gray-800 rounded-lg text-xs text-amber-300 break-all whitespace-pre-wrap max-h-32 overflow-y-auto">
            {rawPayload}
          </pre>
        </div>

        {/* Decoding Layer Tabs */}
        <div className="space-y-2">
          <span className="text-gray-400 font-semibold uppercase text-[10px] block">
            2. Multi-Pass Decoded Transformations
          </span>

          <div className="flex gap-1 border-b border-gray-800 text-xs" role="tablist">
            {(['url', 'base64', 'hex'] as const).map((layer) => (
              <button
                key={layer}
                role="tab"
                aria-selected={activeLayer === layer}
                onClick={() => setActiveLayer(layer)}
                className={`px-3 py-1.5 rounded-t transition-all ${
                  activeLayer === layer
                    ? 'bg-bg text-blue-400 border-t border-x border-gray-800 font-bold'
                    : 'text-gray-500 hover:text-gray-300'
                }`}
              >
                {layer === 'url'
                  ? 'URL Decode'
                  : layer === 'base64'
                    ? 'Base64 Decode'
                    : 'Hex Decode'}
              </button>
            ))}
          </div>

          <pre className="p-3 bg-bg border border-gray-800 rounded-b-lg text-xs text-green-300 break-all whitespace-pre-wrap max-h-36 overflow-y-auto">
            {activeLayer === 'url' && decodedResult.urlDecoded}
            {activeLayer === 'base64' &&
              (decodedResult.base64Decoded || 'No valid Base64 payload detected.')}
            {activeLayer === 'hex' && (decodedResult.hexDecoded || 'No Hex sequence found.')}
          </pre>
        </div>

        {/* Flagged Suspicious Tokens */}
        <div className="space-y-2">
          <span className="text-gray-400 font-semibold uppercase text-[10px] block">
            3. Highlighted OWASP Attack Tokens ({detectedTokens.length})
          </span>

          {detectedTokens.length === 0 ? (
            <div className="p-2 bg-bg border border-gray-800 rounded text-xs text-gray-500 font-sans">
              No standard OWASP signature tokens extracted.
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {detectedTokens.map((t, idx) => (
                <div
                  key={idx}
                  className="p-2 bg-red-950/40 border border-red-900/50 rounded text-xs flex items-center justify-between gap-2"
                >
                  <span className="text-red-300 font-bold font-mono">{t.token}</span>
                  <Badge tone="red">{t.category}</Badge>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Footer Actions */}
      <div className="p-4 bg-surface-3 border-t border-gray-800 flex items-center justify-between">
        <button
          onClick={() => {
            onClose();
            onAskAi(event);
          }}
          className="flex items-center gap-2 px-3.5 py-1.5 bg-green-600/20 text-green-400 border border-green-600/40 rounded hover:bg-green-600/30 text-xs font-semibold transition-all"
        >
          <Sparkles className="w-4 h-4" />
          Analyze Payload with Gemini
        </button>

        <button
          onClick={onClose}
          className="px-4 py-1.5 bg-gray-800 hover:bg-gray-700 text-gray-300 rounded text-xs transition-colors"
        >
          Close
        </button>
      </div>
    </ModalShell>
  );
};
