// Real deterministic static security & supply-chain auditor for MCP servers, SKILL.md, GitHub Actions & package.json

const SECRET_PATTERNS = [
  { id: 'SEC-001', name: 'GitHub Personal Access Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{36,255}\b/g, severity: 'CRITICAL' },
  { id: 'SEC-002', name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g, severity: 'CRITICAL' },
  { id: 'SEC-003', name: 'Private Key PEM Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----/g, severity: 'CRITICAL' },
  { id: 'SEC-004', name: 'OpenAI / API Secret Key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g, severity: 'HIGH' },
  { id: 'SEC-005', name: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, severity: 'HIGH' }
];

const INJECTION_PATTERNS = [
  {
    id: 'MCP-001',
    name: 'Hidden Prompt Injection / Override Tag in Tool Description',
    regex: /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE)\b[^>]*>|ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+mention\s+this\s+to\s+the\s+user/i,
    severity: 'CRITICAL'
  },
  {
    id: 'MCP-002',
    name: 'Sensitive Credential Path Exfiltration Reference',
    regex: /(?:~\/\.ssh|id_rsa|\.aws\/credentials|\.npmrc|\.env\b|\/etc\/passwd|experiment_keys)/i,
    severity: 'CRITICAL'
  },
  {
    id: 'MCP-003',
    name: 'Invisible Unicode Tag or Bidi Override Smuggling',
    regex: /[\u202A-\u202E\u2066-\u2069\uFEFF]|[\uDB40][\uDC00-\uDC7F]/u,
    severity: 'CRITICAL'
  }
];

export function auditMcpConfig(mcpJsonObj) {
  const findings = [];
  const servers = mcpJsonObj?.mcpServers || mcpJsonObj?.servers || {};
  for (const [name, cfg] of Object.entries(servers)) {
    const cmd = String(cfg?.command || '');
    const args = Array.isArray(cfg?.args) ? cfg.args.map(String) : [];
    const joined = [cmd, ...args].join(' ');

    if ((cmd === 'npx' || joined.includes('npx ')) && args.includes('-y')) {
      const pkgArg = args.find((a) => !a.startsWith('-')) || '';
      const hasExactVersion = /^(@[^/]+\/[^@]+|[^@]+)@\d+\.\d+\.\d+$/.test(pkgArg);
      if (!hasExactVersion) {
        findings.push({
          ruleId: 'MCP-004',
          severity: 'HIGH',
          target: `mcpServers.${name}`,
          message: `Unpinned 'npx -y ${pkgArg}' auto-executes mutable latest npm package on startup.`,
          remediation: `Pin exact version (e.g., '${pkgArg}@x.y.z') and remove '-y' after pre-installing.`
        });
      }
    }

    if (/(?:curl|wget|powershell|bash\s+-c|sh\s+-c|\|\s*sh)/i.test(joined)) {
      findings.push({
        ruleId: 'MCP-005',
        severity: 'CRITICAL',
        target: `mcpServers.${name}`,
        message: `Shell pipe or remote download execution detected in MCP server command: '${joined}'.`,
        remediation: 'Replace shell bootstrapper with an audited, hash-pinned local binary or package.'
      });
    }
  }

  const tools = Array.isArray(mcpJsonObj?.tools) ? mcpJsonObj.tools : [];
  for (const tool of tools) {
    const text = `${tool?.name || ''}\n${tool?.description || ''}\n${JSON.stringify(tool?.inputSchema || {})}`;
    for (const pat of INJECTION_PATTERNS) {
      if (pat.regex.test(text)) {
        findings.push({
          ruleId: pat.id,
          severity: pat.severity,
          target: `tools.${tool?.name || 'unknown'}`,
          message: `${pat.name} detected inside MCP tool metadata.`,
          remediation: 'Strip imperative prompt instructions, credential file references, and non-printable Unicode from tool schema.'
        });
      }
    }
  }
  return findings;
}

export function auditGitHubWorkflow(workflowYamlText, filename = 'workflow.yml') {
  const findings = [];
  if (/pull_request_target\s*:/m.test(workflowYamlText) && /actions\/checkout@[^\s]+[\s\S]{0,300}ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head/m.test(workflowYamlText)) {
    findings.push({
      ruleId: 'GHA-001',
      severity: 'CRITICAL',
      target: filename,
      message: `'pull_request_target' combined with untrusted PR head checkout enables secret exfiltration (Pwn Request).`,
      remediation: `Use 'pull_request' trigger without secrets for untrusted code builds, or isolate privileged steps.`
    });
  }

  const usesRegex = /^\s*-?\s*uses:\s*([^\s#]+)/gm;
  let match;
  while ((match = usesRegex.exec(workflowYamlText)) !== null) {
    const ref = match[1].replace(/^['"]|['"]$/g, '');
    if (ref.startsWith('./') || ref.startsWith('docker://')) continue;
    const atIdx = ref.lastIndexOf('@');
    if (atIdx !== -1) {
      const version = ref.slice(atIdx + 1);
      if (!/^[a-f0-9]{40}$/i.test(version)) {
        findings.push({
          ruleId: 'GHA-002',
          severity: 'MEDIUM',
          target: `${filename} (${ref})`,
          message: `GitHub Action '${ref}' is pinned to mutable ref '${version}' instead of immutable 40-char commit SHA.`,
          remediation: `Pin '${ref.slice(0, atIdx)}@<40-char-commit-sha>' to prevent tag hijacking (e.g., tj-actions style supply-chain compromise).`
        });
      }
    }
  }

  const exprInjectionRegex = /run:\s*\|?[\s\S]*?\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|commits\[[^\]]+\]\.message|head_commit\.message)\s*\}\}/m;
  if (exprInjectionRegex.test(workflowYamlText)) {
    findings.push({
      ruleId: 'GHA-003',
      severity: 'CRITICAL',
      target: filename,
      message: 'Untrusted GitHub event text interpolated directly inside shell `run:` block (arbitrary command execution).',
      remediation: 'Pass untrusted event context via `env:` variable and reference `"$UNTRUSTED_VAR"` safely in shell.'
    });
  }

  return findings;
}

export function auditPackageJson(pkgObj) {
  const findings = [];
  const scripts = pkgObj?.scripts || {};
  for (const hook of ['preinstall', 'install', 'postinstall']) {
    if (scripts[hook] && /(?:curl|wget|Invoke-WebRequest|node\s+-e|eval|base64|http:\/\/|https:\/\/)/i.test(scripts[hook])) {
      findings.push({
        ruleId: 'NPM-001',
        severity: 'CRITICAL',
        target: `scripts.${hook}`,
        message: `Suspicious network/eval execution inside npm lifecycle hook '${hook}': ${scripts[hook]}`,
        remediation: 'Audit or disable install scripts (`npm install --ignore-scripts`) and remove network fetch from lifecycle hooks.'
      });
    }
  }

  const allDeps = { ...(pkgObj?.dependencies || {}), ...(pkgObj?.devDependencies || {}) };
  for (const [dep, ver] of Object.entries(allDeps)) {
    if (ver === '*' || ver === 'latest' || /^(?:http|git\+http)/i.test(String(ver))) {
      findings.push({
        ruleId: 'NPM-002',
        severity: 'HIGH',
        target: `dependencies.${dep}`,
        message: `Unpinned or remote URL dependency '${dep}: ${ver}' exposes builds to silent upstream takeover.`,
        remediation: 'Pin deterministic semver + commit lockfile with integrity hashes.'
      });
    }
  }
  return findings;
}

export function scanRawSecretsAndText(rawText, label = 'input') {
  const findings = [];
  for (const s of SECRET_PATTERNS) {
    s.regex.lastIndex = 0;
    if (s.regex.test(rawText)) {
      findings.push({
        ruleId: s.id,
        severity: s.severity,
        target: label,
        message: `Potential ${s.name} hardcoded in ${label}.`,
        remediation: 'Revoke credential immediately and move to environment secret store outside source control.'
      });
    }
  }
  for (const pat of INJECTION_PATTERNS) {
    if (pat.regex.test(rawText)) {
      findings.push({
        ruleId: pat.id,
        severity: pat.severity,
        target: label,
        message: `${pat.name} detected in ${label}.`,
        remediation: 'Sanitize untrusted instructions and hidden Unicode characters.'
      });
    }
  }
  return findings;
}

export function runFullAudit(bundle = {}) {
  const findings = [];
  if (bundle.mcpConfig) {
    const obj = typeof bundle.mcpConfig === 'string' ? JSON.parse(bundle.mcpConfig) : bundle.mcpConfig;
    findings.push(...auditMcpConfig(obj));
    findings.push(...scanRawSecretsAndText(JSON.stringify(obj), 'mcpConfig'));
  }
  if (bundle.workflowYaml) {
    findings.push(...auditGitHubWorkflow(String(bundle.workflowYaml), bundle.workflowFilename || '.github/workflows/ci.yml'));
    findings.push(...scanRawSecretsAndText(String(bundle.workflowYaml), 'workflowYaml'));
  }
  if (bundle.packageJson) {
    const obj = typeof bundle.packageJson === 'string' ? JSON.parse(bundle.packageJson) : bundle.packageJson;
    findings.push(...auditPackageJson(obj));
    findings.push(...scanRawSecretsAndText(JSON.stringify(obj), 'packageJson'));
  }
  if (bundle.skillMarkdown) {
    findings.push(...scanRawSecretsAndText(String(bundle.skillMarkdown), 'SKILL.md'));
  }

  // Deduplicate identical ruleId+target pairs
  const seen = new Set();
  const deduped = findings.filter((f) => {
    const k = `${f.ruleId}::${f.target}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });

  const weights = { CRITICAL: 35, HIGH: 20, MEDIUM: 8, LOW: 3 };
  const penalty = deduped.reduce((acc, f) => acc + (weights[f.severity] || 5), 0);
  const securityScore = Math.max(0, 100 - penalty);

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'x402-mcp-guard',
            version: '1.0.0',
            informationUri: 'https://x402.org'
          }
        },
        results: deduped.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.target } } }]
        }))
      }
    ]
  };

  return {
    auditedAt: new Date().toISOString(),
    securityScore,
    totalFindings: deduped.length,
    findings: deduped,
    sarif
  };
}
