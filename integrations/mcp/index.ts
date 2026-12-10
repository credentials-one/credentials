#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { decryptItemPayload, unwrapVaultKeys } from '@credentials-one/sdk';

const requiredEnv = (name: string): string => {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required.`);
  return value;
};

const csv = (name: string): string[] => requiredEnv(name)
  .split(',')
  .map((value) => value.trim())
  .filter(Boolean);

const allowedIds = new Set(csv('CREDENTIALS_MCP_ALLOWED_ITEM_IDS'));
const allowedFields = new Set(csv('CREDENTIALS_MCP_ALLOWED_FIELDS'));
const validFields = new Set(['title', 'username', 'password', 'url', 'notes', 'totp', 'tags']);
if (allowedIds.size === 0) throw new Error('CREDENTIALS_MCP_ALLOWED_ITEM_IDS must contain at least one item UUID.');
if (allowedFields.size === 0 || [...allowedFields].some((field) => !validFields.has(field))) {
  throw new Error('CREDENTIALS_MCP_ALLOWED_FIELDS must contain one or more of: title, username, password, url, notes, totp, tags.');
}

const baseUrl = (process.env.CREDENTIALS_URL || process.env.CREDENTIALS_BASE_URL || 'https://credentials.one').trim().replace(/\/+$/, '');
const token = requiredEnv('CREDENTIALS_TOKEN');
const decryptionKey = process.env.CREDENTIALS_KEY?.trim();
const apiRoot = baseUrl.endsWith('/api/v1') ? baseUrl : `${baseUrl}/api/v1`;

async function requestField(itemId: string, field: string, reason: string): Promise<unknown> {
  const response = await fetch(`${apiRoot}/items/${encodeURIComponent(itemId)}/access`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    cache: 'no-store',
    body: JSON.stringify({ field, reason }),
  });
  const payload = await response.json().catch(() => ({})) as Record<string, any>;
  if (!response.ok) throw new Error(typeof payload.error === 'string' ? payload.error : `Credentials.one returned HTTP ${response.status}.`);
  if (Object.hasOwn(payload, 'value')) return payload.value;
  if (!decryptionKey || !payload.keys || !payload.encryptedData || !payload.iv) {
    throw new Error('This token returned local-mode ciphertext, but CREDENTIALS_KEY is missing or the response is incomplete.');
  }
  const vaultKeys = unwrapVaultKeys(decryptionKey, payload.keys);
  const data = decryptItemPayload(payload.encryptedData, payload.iv, payload.encryptedAccountKey, vaultKeys);
  return data[field] ?? null;
}
const server = new McpServer({ name: 'credentials-one', version: '1.0.8' });

server.registerTool(
  'list_allowed_credentials',
  {
    title: 'List allowed credentials',
    description: 'List the vault item UUIDs this MCP server has been configured to access. Does not return credential values.',
    inputSchema: {},
  },
  async () => ({
    content: [{
      type: 'text',
      text: JSON.stringify({ itemIds: [...allowedIds], allowedFields: [...allowedFields] }),
    }],
  })
);

server.registerTool(
  'get_credential_field',
  {
    title: 'Get an allowed credential field',
    description: 'Retrieve one user-authorized field from an allowlisted vault item. A specific reason is required and is recorded in the Credentials.one audit trail before the value is released.',
    inputSchema: {
      itemId: z.string().uuid().describe('Credential item UUID from list_allowed_credentials.'),
      field: z.enum(['title', 'username', 'password', 'url', 'notes', 'totp', 'tags']).describe('The single field requested.'),
      reason: z.string().trim().min(10).max(500).describe('Explain why this field is needed for the current task. The product records this text in its audit trail.'),
    },
  },
  async ({ itemId, field, reason }) => {
    if (!allowedIds.has(itemId)) {
      return { isError: true, content: [{ type: 'text', text: 'This credential is not allowed by the MCP server configuration.' }] };
    }
    if (!allowedFields.has(field)) {
      return { isError: true, content: [{ type: 'text', text: 'This field is not allowed by the MCP server configuration.' }] };
    }
    try {
      const value = await requestField(itemId, field, reason);
      return {
        content: [{ type: 'text', text: value === null || value === undefined ? '' : typeof value === 'string' ? value : JSON.stringify(value) }],
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Credential access failed.';
      return { isError: true, content: [{ type: 'text', text: message }] };
    }
  }
);

const transport = new StdioServerTransport();
await server.connect(transport);
