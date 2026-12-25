import crypto from 'node:crypto';

const SUPPORTED_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const MAX_MCP_BODY_BYTES = 5 * 1024 * 1024;
const SSE_KEEPALIVE_MS = 5000;

function sendJsonRpc(res, status, payload, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(payload));
}

async function readJson(req) {
  const chunks = [];
  let total = 0;
  for await (const c of req) {
    total += c.length;
    if (total > MAX_MCP_BODY_BYTES) {
      throw new Error('payload_too_large');
    }
    chunks.push(c);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return JSON.parse(text);
}

export function createMcpHandler({ dispatcher, serverInfo = { name: 'gem-local', version: '1.0.0' } }) {
  const sessions = new Map();

  async function processMessage(msg, ctx) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return {
        response: { jsonrpc: '2.0', id: msg?.id ?? null, error: { code: -32600, message: 'Invalid Request' } },
      };
    }

    const { id, method, params } = msg;
    const isNotification = id === undefined;

    if (method === 'initialize') {
      const requestedVersion = params?.protocolVersion;
      const version = SUPPORTED_VERSIONS.includes(requestedVersion) ? requestedVersion : SUPPORTED_VERSIONS[0];
      const sessionId = crypto.randomUUID();
      sessions.set(sessionId, { created_at: Date.now(), version, client_id: ctx.client_id });
      return {
        sessionId,
        response: {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: version,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo,
          },
        },
      };
    }

    if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
      return { notification: true };
    }

    if (isNotification) {
      return { notification: true };
    }

    if (method === 'ping') {
      return { response: { jsonrpc: '2.0', id, result: {} } };
    }

    if (method === 'tools/list') {
      return {
        response: {
          jsonrpc: '2.0',
          id,
          result: {
            tools: dispatcher.tools,
          },
        },
      };
    }

    if (method === 'tools/call') {
      const name = params?.name;
      const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
      if (typeof name !== 'string' || !name) {
        return {
          response: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Missing tool name' } },
        };
      }
      const result = await dispatcher.dispatch(name, args, ctx);
      return {
        response: {
          jsonrpc: '2.0',
          id,
          result,
        },
      };
    }

    return {
      response: { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } },
    };
  }

  async function handleRequest(req, res, authContext) {
    if (req.method === 'DELETE') {
      const sid = String(req.headers['mcp-session-id'] || '');
      if (sid) sessions.delete(sid);
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === 'GET') {
      // Minimal standalone SSE stream for clients that open GET /mcp
      const accept = String(req.headers.accept || '');
      if (!accept.includes('text/event-stream')) {
        res.writeHead(405, { Allow: 'POST, GET, DELETE' });
        res.end();
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-store',
        'Connection': 'keep-alive',
      });
      res.write(': connected\n\n');
      const timer = setInterval(() => {
        try {
          res.write(': keepalive\n\n');
        } catch {
          clearInterval(timer);
        }
      }, SSE_KEEPALIVE_MS * 3);
      timer.unref?.();
      req.on('close', () => clearInterval(timer));
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { Allow: 'POST, GET, DELETE' });
      res.end();
      return;
    }

    let body;
    try {
      body = await readJson(req);
    } catch (err) {
      const code = err.message === 'payload_too_large' ? -32600 : -32700;
      sendJsonRpc(res, err.message === 'payload_too_large' ? 413 : 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code, message: err.message === 'payload_too_large' ? 'Payload too large' : 'Parse error' },
      });
      return;
    }

    const accept = String(req.headers.accept || '');
    const wantsSse = accept.includes('text/event-stream');
    const isBatch = Array.isArray(body);

    if (!isBatch && wantsSse && body?.method === 'tools/call') {
      // Streamable HTTP SSE with keepalive during approval wait / long execution
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-store',
        'Connection': 'keep-alive',
      });
      let closed = false;
      req.on('close', () => {
        closed = true;
      });
      const keepalive = setInterval(() => {
        if (!closed) {
          try {
            res.write(': keepalive\n\n');
          } catch {
            closed = true;
          }
        }
      }, SSE_KEEPALIVE_MS);
      keepalive.unref?.();

      try {
        const outcome = await processMessage(body, authContext);
        if (!closed && outcome.response) {
          res.write(`event: message\ndata: ${JSON.stringify(outcome.response)}\n\n`);
        }
      } finally {
        clearInterval(keepalive);
        if (!closed) res.end();
      }
      return;
    }

    if (isBatch) {
      const results = [];
      let assignedSessionId = null;
      for (const msg of body) {
        const outcome = await processMessage(msg, authContext);
        if (outcome.sessionId) assignedSessionId = outcome.sessionId;
        if (outcome.response) results.push(outcome.response);
      }
      if (results.length === 0) {
        res.writeHead(202);
        res.end();
        return;
      }
      sendJsonRpc(res, 200, results, assignedSessionId ? { 'Mcp-Session-Id': assignedSessionId } : {});
      return;
    }

    const outcome = await processMessage(body, authContext);
    if (outcome.notification) {
      res.writeHead(202);
      res.end();
      return;
    }
    const headers = outcome.sessionId ? { 'Mcp-Session-Id': outcome.sessionId } : {};
    sendJsonRpc(res, 200, outcome.response, headers);
  }

  return { handleRequest };
}
