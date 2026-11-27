import http from 'node:http';
import { runFullAudit } from './auditor.mjs';
import {
  buildPaymentRequiredPayload,
  X402Verifier,
  DEFAULT_PAY_TO,
  DEFAULT_PRICE_USDC_UNITS
} from './x402.mjs';

export function createGuardHandler({
  payTo = DEFAULT_PAY_TO,
  priceUnits = DEFAULT_PRICE_USDC_UNITS,
  facilitatorUrl = process.env.X402_FACILITATOR_URL || null
} = {}) {
  const verifier = new X402Verifier({ payTo, minAmountUnits: BigInt(priceUnits), facilitatorUrl });

  return async function handleWebRequest(request) {
    const url = new URL(request.url, 'http://localhost');

    if (request.method === 'GET' && url.pathname === '/health') {
      return Response.json({
        service: 'x402-mcp-guard',
        version: '1.0.0',
        status: 'ok',
        payment: {
          protocol: 'x402-v2',
          network: 'eip155:8453',
          asset: 'USDC',
          payTo,
          priceUsdc: '$0.10'
        }
      });
    }

    // Free preview endpoint (counts findings only, redacts full SARIF & remediations to drive conversion)
    if (request.method === 'POST' && url.pathname === '/api/v1/quick-preview') {
      const body = await request.json();
      const full = runFullAudit(body);
      return Response.json({
        tier: 'FREE_PREVIEW',
        securityScore: full.securityScore,
        totalFindings: full.totalFindings,
        severities: full.findings.map((f) => ({ ruleId: f.ruleId, severity: f.severity })),
        upgradeNotice: 'Call POST /api/v1/deep-audit via x402 ($0.10 USDC on Base) for full SARIF 2.1.0 report & remediations.'
      });
    }

    // Paid x402 v2 endpoint -> Full SARIF 2.1.0 + exact targets + remediations
    if (request.method === 'POST' && url.pathname === '/api/v1/deep-audit') {
      const sigHeader =
        request.headers.get('payment-signature') ||
        request.headers.get('x-payment');

      const check = await verifier.verifyAndSettle(sigHeader);
      if (!check.ok) {
        const challenge = buildPaymentRequiredPayload({
          resource: url.pathname,
          payTo,
          maxAmountRequired: priceUnits
        });
        challenge.reason = check.reason;
        const encodedChallenge = Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64');
        return new Response(JSON.stringify(challenge, null, 2), {
          status: 402,
          headers: {
            'Content-Type': 'application/json',
            'PAYMENT-REQUIRED': encodedChallenge
          }
        });
      }

      const body = await request.json();
      const report = runFullAudit(body);
      const receipt = {
        success: true,
        network: check.network,
        payer: check.payer,
        payTo: check.payTo,
        amountUnits: check.amountUnits,
        transaction: check.settlementTx
      };
      const encodedReceipt = Buffer.from(JSON.stringify(receipt), 'utf8').toString('base64');

      return new Response(JSON.stringify({ tier: 'PAID_X402', receipt, report }, null, 2), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'PAYMENT-RESPONSE': encodedReceipt
        }
      });
    }

    // Streamable-HTTP MCP JSON-RPC 2.0 endpoint (/mcp) for Smithery / Glama / Claude / Cursor / Agents
    if (request.method === 'POST' && url.pathname === '/mcp') {
      const rpc = await request.json();
      const { id = null, method, params = {} } = rpc;

      if (method === 'initialize') {
        return Response.json({
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2025-06-18',
            serverInfo: { name: 'x402-mcp-guard', version: '1.0.0' },
            capabilities: { tools: {} }
          }
        });
      }

      if (method === 'tools/list') {
        return Response.json({
          jsonrpc: '2.0',
          id,
          result: {
            tools: [
              {
                name: 'quick_security_preview',
                description: 'Free quick supply-chain & prompt-injection score preview for mcp.json, SKILL.md, GitHub Actions YAML, and package.json.',
                inputSchema: {
                  type: 'object',
                  properties: {
                    mcpConfig: { type: 'object' },
                    workflowYaml: { type: 'string' },
                    packageJson: { type: 'object' },
                    skillMarkdown: { type: 'string' }
                  }
                }
              },
              {
                name: 'deep_sarif_security_audit',
                description: 'Paid ($0.10 USDC on Base via x402 PAYMENT-SIGNATURE header) full SARIF 2.1.0 security audit with exact targets & remediations.',
                inputSchema: {
                  type: 'object',
                  properties: {
                    mcpConfig: { type: 'object' },
                    workflowYaml: { type: 'string' },
                    packageJson: { type: 'object' },
                    skillMarkdown: { type: 'string' }
                  }
                }
              }
            ]
          }
        });
      }

      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        if (toolName === 'quick_security_preview') {
          const full = runFullAudit(toolArgs);
          return Response.json({
            jsonrpc: '2.0',
            id,
            result: {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify({
                    securityScore: full.securityScore,
                    totalFindings: full.totalFindings,
                    ruleIds: full.findings.map((f) => f.ruleId)
                  })
                }
              ]
            }
          });
        }
        if (toolName === 'deep_sarif_security_audit') {
          const sigHeader = request.headers.get('payment-signature') || request.headers.get('x-payment');
          const check = await verifier.verifyAndSettle(sigHeader);
          if (!check.ok) {
            const challenge = buildPaymentRequiredPayload({
              resource: '/mcp#deep_sarif_security_audit',
              payTo,
              maxAmountRequired: priceUnits
            });
            return new Response(
              JSON.stringify({
                jsonrpc: '2.0',
                id,
                error: { code: 402, message: `x402 Payment Required: ${check.reason}`, data: challenge }
              }),
              {
                status: 402,
                headers: {
                  'Content-Type': 'application/json',
                  'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64')
                }
              }
            );
          }
          const report = runFullAudit(toolArgs);
          return Response.json({
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(report) }]
            }
          });
        }
      }

      return Response.json({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown method: ${method}` } }, { status: 404 });
    }

    return Response.json({ error: 'Not Found' }, { status: 404 });
  };
}

// Node.js HTTP server adapter (for local execution & self-testing)
export function startNodeServer({ port = 0, ...opts } = {}) {
  const handler = createGuardHandler(opts);
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const bodyBuf = Buffer.concat(chunks);
    const webReq = new Request(`http://${req.headers.host || 'localhost'}${req.url}`, {
      method: req.method,
      headers: req.headers,
      body: req.method === 'GET' || req.method === 'HEAD' ? undefined : bodyBuf
    });
    const webRes = await handler(webReq);
    res.statusCode = webRes.status;
    webRes.headers.forEach((v, k) => res.setHeader(k, v));
    const outBuf = Buffer.from(await webRes.arrayBuffer());
    res.end(outBuf);
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

// Cloudflare Worker default export ($0 free-tier edge deployment ready)
export default {
  fetch: createGuardHandler({ facilitatorUrl: 'https://x402.org/facilitator' })
};
