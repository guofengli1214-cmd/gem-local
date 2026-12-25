import fs from 'node:fs/promises';
import path from 'node:path';
import { summarizeParams } from '../audit.mjs';
import { evaluateCommand } from '../security/cmd-guard.mjs';
import { resolveExistingPath, resolveWriteTarget, safeWriteFile } from '../security/path-guard.mjs';
import { detectMediaType, extractPdfText, readImageFile } from './media.mjs';
import { killUserProcess, listPorts, listProcesses } from './process-mgr.mjs';
import { runSearch } from './search.mjs';

const MAX_READ_BYTES = 2 * 1024 * 1024;
const MAX_DIR_ENTRIES = 500;
const MAX_DIFF_PREVIEW_CHARS = 8000;

export const TOOL_DEFINITIONS = [
  {
    name: 'read',
    description: 'Read a text file (with optional 1-based line offset/limit), image (returns base64 image block), PDF (extracts text), or list a single-level directory inside whitelisted paths.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path to a file or directory inside allowed_roots.' },
        offset: { type: 'integer', description: 'Optional 1-based starting line number (text/PDF only).' },
        limit: { type: 'integer', description: 'Optional maximum number of lines to return (text/PDF only).' },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'write',
    description: 'Create or overwrite a file inside a writable (rw) whitelisted directory.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path to the file inside a writable allowed_root.' },
        content: { type: 'string', description: 'Full UTF-8 file content to write.' },
      },
      required: ['path', 'content'],
      additionalProperties: false,
    },
  },
  {
    name: 'edit',
    description: 'Replace an exact text snippet in an existing file inside a writable (rw) whitelisted directory.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Absolute path to the existing file inside a writable allowed_root.' },
        old_text: { type: 'string', description: 'Exact text to locate and replace.' },
        new_text: { type: 'string', description: 'Replacement text.' },
        replace_all: { type: 'boolean', description: 'Replace all occurrences instead of requiring a single match.' },
      },
      required: ['path', 'old_text', 'new_text'],
      additionalProperties: false,
    },
  },
  {
    name: 'bash',
    description: 'Run a shell command inside a whitelisted directory (supports background promotion for long commands), poll a background job status, or kill a running job.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['run', 'status', 'kill'], description: 'Default is "run".' },
        command: { type: 'string', description: 'Command string (required when action="run").' },
        cwd: { type: 'string', description: 'Absolute working directory inside allowed_roots (optional if only one root exists).' },
        background: { type: 'boolean', description: 'Start immediately in background and return job_id.' },
        foreground_timeout_ms: { type: 'integer', description: 'Override foreground wait before auto-promoting to background.' },
        job_id: { type: 'string', description: 'Job ID (required for action="status" or "kill").' },
        tail_lines: { type: 'integer', description: 'Tail lines to return when polling status (default 80).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'search',
    description: 'Search files strictly inside whitelisted directories using grep (content search) or glob (filename matching).',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['grep', 'glob'], description: 'Default is "grep".' },
        pattern: { type: 'string', description: 'Search text/regex (for grep) or glob pattern (for glob).' },
        path: { type: 'string', description: 'Optional directory or file path inside allowed_roots.' },
        glob: { type: 'string', description: 'Optional filename glob filter for grep mode (e.g. "*.mjs").' },
        regex: { type: 'boolean', description: 'Treat grep pattern as regular expression (default false).' },
        case_sensitive: { type: 'boolean', description: 'Case-sensitive grep matching (default false).' },
        include_hidden: { type: 'boolean', description: 'Include dotfiles in results (default false).' },
        max_results: { type: 'integer', description: 'Maximum matches to return (default 100, max 500).' },
      },
      required: ['pattern'],
      additionalProperties: false,
    },
  },
  {
    name: 'process',
    description: 'List processes, inspect listening/open ports, or kill a process owned strictly by the current OS user.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list', 'ports', 'kill'], description: 'Default is "list".' },
        filter: { type: 'string', description: 'Filter substring for list/ports.' },
        port: { type: 'integer', description: 'Filter by TCP/UDP port number (action="ports").' },
        pid: { type: 'integer', description: 'Target PID (required for action="kill").' },
        signal: { type: 'string', enum: ['SIGTERM', 'SIGKILL', 'SIGINT', 'SIGHUP'], description: 'Signal for kill (default SIGTERM).' },
        limit: { type: 'integer', description: 'Max entries to return (default 100, max 500).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'clipboard',
    description: 'Read or write the OS clipboard (cross-platform: wl-clipboard/xclip/xsel on Linux, pbcopy/pbpaste on macOS, PowerShell on Windows).',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['read', 'write'], description: 'Default is "read".' },
        text: { type: 'string', description: 'Text to write (required when action="write").' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'cron',
    description: 'Manage persistent scheduled commands (5-field cron, @hourly/@daily/@weekly, or @every <N><s|m|h>). Dangerous commands are always hard-denied.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list', 'add', 'remove', 'enable', 'disable', 'run_now'], description: 'Default is "list".' },
        id: { type: 'string', description: 'Job ID (for remove/enable/disable/run_now).' },
        name: { type: 'string', description: 'Optional human-readable label (for add).' },
        schedule: { type: 'string', description: 'Cron expression or @every shorthand (for add).' },
        command: { type: 'string', description: 'Shell command to execute (for add).' },
        cwd: { type: 'string', description: 'Working directory inside allowed_roots (for add).' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'browser',
    description: 'Launch or control BrowserOS Neo / ego-lite via MCP HTTP or CDP (status, launch, tabs, open, screenshot, text, click, type, eval, close).',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['status', 'launch', 'tabs', 'open', 'screenshot', 'text', 'click', 'type', 'eval', 'close'],
          description: 'Default is "status".',
        },
        profile: { type: 'string', description: 'Profile name in config.browser.profiles (default: browseros-neo; also ego-lite).' },
        protocol: { type: 'string', enum: ['auto', 'cdp', 'mcp'], description: 'Override profile protocol.' },
        cdp_url: { type: 'string', description: 'Override CDP endpoint URL (e.g. http://127.0.0.1:9222).' },
        mcp_url: { type: 'string', description: 'Override Browser MCP HTTP endpoint URL.' },
        target_id: { type: 'string', description: 'Tab/page ID.' },
        url: { type: 'string', description: 'HTTP/HTTPS URL (for open).' },
        new_tab: { type: 'boolean', description: 'Open URL in a new tab (CDP).' },
        selector: { type: 'string', description: 'CSS selector (CDP) or ref ID (MCP) for click/type/text.' },
        x: { type: 'number', description: 'Viewport X coordinate (CDP click).' },
        y: { type: 'number', description: 'Viewport Y coordinate (CDP click).' },
        text: { type: 'string', description: 'Text to type (for action="type").' },
        clear: { type: 'boolean', description: 'Clear field before typing (default true).' },
        submit: { type: 'boolean', description: 'Submit form after typing (default false).' },
        expression: { type: 'string', description: 'JS expression (for action="eval").' },
        full_page: { type: 'boolean', description: 'Capture full page screenshot (CDP/MCP).' },
        format: { type: 'string', enum: ['jpeg', 'png'], description: 'Screenshot format (default jpeg for compact MCP transfer).' },
        quality: { type: 'integer', minimum: 10, maximum: 100, description: 'JPEG screenshot quality 10-100 (default 60).' },
        max_width: { type: 'integer', minimum: 320, maximum: 4096, description: 'Max viewport screenshot width in pixels for MCP backend (default 1280, skipped when full_page=true).' },
        max_chars: { type: 'integer', description: 'Max text length to return (default 20000).' },
        mcp_tool: { type: 'string', description: 'Optional raw MCP tool name for BrowserOS Neo passthrough.' },
        mcp_args: { type: 'object', description: 'Optional raw MCP tool arguments.' },
      },
      additionalProperties: false,
    },
  },
];

function makeSimpleDiff(oldText, newText) {
  const oldLines = oldText.split('\n');
  const newLines = newText.split('\n');
  let start = 0;
  while (start < oldLines.length && start < newLines.length && oldLines[start] === newLines[start]) {
    start += 1;
  }
  let endOld = oldLines.length;
  let endNew = newLines.length;
  while (endOld > start && endNew > start && oldLines[endOld - 1] === newLines[endNew - 1]) {
    endOld -= 1;
    endNew -= 1;
  }
  const lines = [];
  const ctxStart = Math.max(0, start - 2);
  for (let i = ctxStart; i < start; i += 1) lines.push(`  ${oldLines[i]}`);
  for (let i = start; i < endOld; i += 1) lines.push(`- ${oldLines[i]}`);
  for (let i = start; i < endNew; i += 1) lines.push(`+ ${newLines[i]}`);
  const ctxEnd = Math.min(oldLines.length, endOld + 2);
  for (let i = endOld; i < ctxEnd; i += 1) lines.push(`  ${oldLines[i]}`);
  const out = lines.join('\n');
  return out.length > MAX_DIFF_PREVIEW_CHARS ? `${out.slice(0, MAX_DIFF_PREVIEW_CHARS)}\n…(truncated)` : out;
}

function okResult(payload) {
  return {
    content: [{ type: 'text', text: typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2) }],
  };
}

function errResult(message) {
  return {
    isError: true,
    content: [{ type: 'text', text: String(message) }],
  };
}

export function createToolDispatcher({
  config,
  approval,
  bashRunner,
  audit,
  clipboard = null,
  cronScheduler = null,
  browser = null,
}) {
  async function handleRead(args, ctx) {
    const start = Date.now();
    const { targetReal, root } = await resolveExistingPath(args.path, 'ro', config);
    const st = await fs.stat(targetReal);

    if (st.isDirectory()) {
      const dirents = await fs.readdir(targetReal, { withFileTypes: true });
      dirents.sort((a, b) => a.name.localeCompare(b.name));
      const truncated = dirents.length > MAX_DIR_ENTRIES;
      const entries = dirents.slice(0, MAX_DIR_ENTRIES).map((d) => (d.isDirectory() ? `${d.name}/` : d.name));
      await audit.log({
        event: 'tool_call',
        tool: 'read',
        client_id: ctx.client_id,
        params_summary: summarizeParams('read', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      return okResult({ path: targetReal, type: 'directory', mode: root.mode, entries, truncated });
    }

    // Peek header bytes to detect image / PDF reliably
    const fh = await fs.open(targetReal, 'r');
    const headBuf = Buffer.alloc(Math.min(16, st.size));
    try {
      if (headBuf.length > 0) {
        await fh.read(headBuf, 0, headBuf.length, 0);
      }
    } finally {
      await fh.close();
    }

    const media = detectMediaType(targetReal, headBuf);

    if (media.kind === 'image') {
      const img = await readImageFile(targetReal, st, media.mimeType);
      await audit.log({
        event: 'tool_call',
        tool: 'read',
        client_id: ctx.client_id,
        params_summary: summarizeParams('read', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      return {
        isError: false,
        content: [
          { type: 'image', data: img.base64, mimeType: img.mimeType },
          {
            type: 'text',
            text: JSON.stringify({ path: targetReal, type: 'image', mode: root.mode, mimeType: img.mimeType, bytes: img.bytes }, null, 2),
          },
        ],
      };
    }

    if (media.kind === 'pdf') {
      const pdf = await extractPdfText(targetReal, st);
      let output = pdf.text;
      let totalLines = null;
      if (args.offset !== undefined || args.limit !== undefined) {
        const lines = pdf.text.split('\n');
        totalLines = lines.length;
        const offset = Math.max(1, Number(args.offset ?? 1));
        const limit = Math.max(1, Math.min(5000, Number(args.limit ?? lines.length)));
        output = lines.slice(offset - 1, offset - 1 + limit).join('\n');
      }
      await audit.log({
        event: 'tool_call',
        tool: 'read',
        client_id: ctx.client_id,
        params_summary: summarizeParams('read', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      return okResult({
        path: targetReal,
        type: 'pdf',
        extractor: pdf.extractor,
        mode: root.mode,
        size: st.size,
        total_lines: totalLines,
        ...(pdf.hint ? { hint: pdf.hint } : {}),
        content: output,
      });
    }

    if (st.size > MAX_READ_BYTES) {
      throw new Error(`file exceeds read limit (${st.size} > ${MAX_READ_BYTES} bytes)`);
    }

    const content = await fs.readFile(targetReal, 'utf8');
    let output = content;
    let totalLines = null;
    if (args.offset !== undefined || args.limit !== undefined) {
      const lines = content.split('\n');
      totalLines = lines.length;
      const offset = Math.max(1, Number(args.offset ?? 1));
      const limit = Math.max(1, Math.min(5000, Number(args.limit ?? lines.length)));
      output = lines.slice(offset - 1, offset - 1 + limit).join('\n');
    }

    await audit.log({
      event: 'tool_call',
      tool: 'read',
      client_id: ctx.client_id,
      params_summary: summarizeParams('read', args),
      decision: 'auto_allowed',
      approver_channel: 'policy',
      duration_ms: Date.now() - start,
    });
    return okResult({ path: targetReal, type: 'file', mode: root.mode, size: st.size, total_lines: totalLines, content: output });
  }

  async function handleWrite(args, ctx) {
    const start = Date.now();
    if (typeof args.content !== 'string') {
      throw new Error('write.content must be a string');
    }
    const target = await resolveWriteTarget(args.path, config);
    const preview = args.content.length > MAX_DIFF_PREVIEW_CHARS
      ? `${args.content.slice(0, MAX_DIFF_PREVIEW_CHARS)}\n…(truncated)`
      : args.content;

    const approvalRes = await approval.requestApproval({
      tool: 'write',
      targetPath: target.targetPath,
      title: `${target.exists ? 'Overwrite' : 'Create'} ${target.targetPath}`,
      summary: `${target.exists ? '覆写已有文件' : '新建文件'}（${Buffer.byteLength(args.content, 'utf8')} bytes）`,
      detail: preview,
      risk_level: 'normal',
    });

    if (!approvalRes.approved) {
      await audit.log({
        event: 'tool_call',
        tool: 'write',
        client_id: ctx.client_id,
        params_summary: summarizeParams('write', args),
        decision: approvalRes.decision,
        approver_channel: approvalRes.channel,
        duration_ms: Date.now() - start,
      });
      return errResult(`write denied (${approvalRes.decision})`);
    }

    await safeWriteFile(target.targetPath, args.content, config);
    await audit.log({
      event: 'tool_call',
      tool: 'write',
      client_id: ctx.client_id,
      params_summary: summarizeParams('write', args),
      decision: approvalRes.decision,
      approver_channel: approvalRes.channel,
      matched_rule: approvalRes.matchedRule,
      duration_ms: Date.now() - start,
    });
    return okResult({
      ok: true,
      path: target.targetPath,
      created: !target.exists,
      bytes: Buffer.byteLength(args.content, 'utf8'),
      decision: approvalRes.decision,
    });
  }

  async function handleEdit(args, ctx) {
    const start = Date.now();
    if (typeof args.old_text !== 'string' || !args.old_text) {
      throw new Error('edit.old_text must be a non-empty string');
    }
    if (typeof args.new_text !== 'string') {
      throw new Error('edit.new_text must be a string');
    }

    const target = await resolveWriteTarget(args.path, config);
    if (!target.exists) {
      throw new Error(`edit target does not exist: ${args.path}`);
    }

    const current = await fs.readFile(target.targetPath, 'utf8');
    const occurrences = current.split(args.old_text).length - 1;
    if (occurrences === 0) {
      throw new Error('edit.old_text not found in file');
    }
    if (occurrences > 1 && !args.replace_all) {
      throw new Error(`edit.old_text matched ${occurrences} times; provide more context or set replace_all: true`);
    }

    const updated = args.replace_all
      ? current.split(args.old_text).join(args.new_text)
      : current.replace(args.old_text, () => args.new_text);

    const diff = makeSimpleDiff(current, updated);
    const approvalRes = await approval.requestApproval({
      tool: 'edit',
      targetPath: target.targetPath,
      title: `Edit ${target.targetPath}`,
      summary: `修改文件（匹配 ${occurrences} 处${args.replace_all ? '，全部替换' : ''}）`,
      detail: diff,
      risk_level: 'normal',
    });

    if (!approvalRes.approved) {
      await audit.log({
        event: 'tool_call',
        tool: 'edit',
        client_id: ctx.client_id,
        params_summary: summarizeParams('edit', args),
        decision: approvalRes.decision,
        approver_channel: approvalRes.channel,
        duration_ms: Date.now() - start,
      });
      return errResult(`edit denied (${approvalRes.decision})`);
    }

    const latest = await fs.readFile(target.targetPath, 'utf8');
    if (latest !== current) {
      throw new Error('file changed while awaiting approval; please retry edit');
    }

    await safeWriteFile(target.targetPath, updated, config);
    await audit.log({
      event: 'tool_call',
      tool: 'edit',
      client_id: ctx.client_id,
      params_summary: summarizeParams('edit', args),
      decision: approvalRes.decision,
      approver_channel: approvalRes.channel,
      matched_rule: approvalRes.matchedRule,
      duration_ms: Date.now() - start,
    });
    return okResult({ ok: true, path: target.targetPath, replacements: occurrences, decision: approvalRes.decision });
  }

  async function handleBash(args, ctx) {
    const start = Date.now();
    const action = args.action || 'run';

    if (action === 'status') {
      if (!args.job_id) throw new Error('bash status requires job_id');
      const status = bashRunner.getStatus(args.job_id, args.tail_lines ?? 80);
      await audit.log({
        event: 'tool_call',
        tool: 'bash',
        client_id: ctx.client_id,
        params_summary: summarizeParams('bash', args),
        decision: 'auto_status',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
        exit_code: status?.exit_code ?? null,
      });
      if (!status) return errResult(`unknown job_id: ${args.job_id}`);
      return okResult(status);
    }

    if (action === 'kill') {
      if (!args.job_id) throw new Error('bash kill requires job_id');
      const status = bashRunner.getStatus(args.job_id, 5);
      if (!status) return errResult(`unknown job_id: ${args.job_id}`);
      const approvalRes = await approval.requestApproval({
        tool: 'bash',
        action: 'kill',
        title: `Kill background job ${args.job_id}`,
        summary: `终止后台任务（pid=${status.pid}）`,
        detail: `job_id: ${args.job_id}\nstatus: ${status.status}`,
        risk_level: 'high_risk',
        risk_reasons: ['process termination always requires approval'],
      });
      if (!approvalRes.approved) {
        await audit.log({
          event: 'tool_call',
          tool: 'bash',
          client_id: ctx.client_id,
          params_summary: summarizeParams('bash', args),
          decision: approvalRes.decision,
          approver_channel: approvalRes.channel,
          duration_ms: Date.now() - start,
        });
        return errResult(`bash kill denied (${approvalRes.decision})`);
      }
      const killed = bashRunner.killJob(args.job_id);
      await audit.log({
        event: 'tool_call',
        tool: 'bash',
        client_id: ctx.client_id,
        params_summary: summarizeParams('bash', args),
        decision: approvalRes.decision,
        approver_channel: approvalRes.channel,
        duration_ms: Date.now() - start,
      });
      return okResult(killed);
    }

    if (typeof args.command !== 'string' || !args.command.trim()) {
      throw new Error('bash run requires a non-empty command');
    }

    const cwdInput = args.cwd
      || (config.allowed_roots.length === 1 ? config.allowed_roots[0].path : null);
    if (!cwdInput) {
      throw new Error('bash run requires cwd when allowed_roots has 0 or multiple entries');
    }

    const { targetReal: cwdReal } = await resolveExistingPath(cwdInput, 'ro', config);
    const cwdStat = await fs.stat(cwdReal);
    if (!cwdStat.isDirectory()) {
      throw new Error(`bash cwd must be a directory: ${cwdInput}`);
    }

    const cmdCheck = evaluateCommand(args.command, config);
    if (cmdCheck.level === 'deny') {
      await audit.log({
        event: 'tool_call',
        tool: 'bash',
        client_id: ctx.client_id,
        params_summary: summarizeParams('bash', args),
        decision: 'denied_policy',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
        error: cmdCheck.reasons.join('; '),
      });
      return errResult(`command blocked by safety policy: ${cmdCheck.reasons.join('; ')}`);
    }

    const riskReasons = [...cmdCheck.reasons];
    if (cmdCheck.hasShellMeta) riskReasons.push('contains shell chaining/redirection/substitution metacharacters');
    if (cmdCheck.hasDynamicExpansion) riskReasons.push('contains variable or home-directory expansion');

    const approvalRes = await approval.requestApproval({
      tool: 'bash',
      action: 'run',
      command: args.command,
      cwd: cwdReal,
      cmdCheck,
      title: `Run command in ${path.basename(cwdReal) || cwdReal}`,
      summary: `cwd: ${cwdReal}`,
      detail: args.command,
      risk_level: cmdCheck.level === 'high_risk' ? 'high_risk' : 'normal',
      risk_reasons: riskReasons,
    });

    if (!approvalRes.approved) {
      await audit.log({
        event: 'tool_call',
        tool: 'bash',
        client_id: ctx.client_id,
        params_summary: summarizeParams('bash', args),
        decision: approvalRes.decision,
        approver_channel: approvalRes.channel,
        duration_ms: Date.now() - start,
      });
      return errResult(`bash command denied (${approvalRes.decision})`);
    }

    const runResult = await bashRunner.run({
      command: args.command,
      cwd: cwdReal,
      background: Boolean(args.background),
      foreground_timeout_ms: args.foreground_timeout_ms,
    });

    await audit.log({
      event: 'tool_call',
      tool: 'bash',
      client_id: ctx.client_id,
      params_summary: summarizeParams('bash', args),
      decision: approvalRes.decision,
      approver_channel: approvalRes.channel,
      matched_rule: approvalRes.matchedRule,
      duration_ms: Date.now() - start,
      exit_code: runResult.exit_code ?? null,
    });

    return okResult(runResult);
  }

  async function handleSearch(args, ctx) {
    const start = Date.now();
    const res = await runSearch(args, config);
    await audit.log({
      event: 'tool_call',
      tool: 'search',
      client_id: ctx.client_id,
      params_summary: summarizeParams('search', args),
      decision: 'auto_allowed',
      approver_channel: 'policy',
      duration_ms: Date.now() - start,
    });
    return okResult(res);
  }

  async function handleProcess(args, ctx) {
    const start = Date.now();
    const action = args.action || 'list';
    if (action === 'list') {
      const res = await listProcesses({ filter: args.filter, limit: args.limit });
      await audit.log({
        event: 'tool_call',
        tool: 'process',
        client_id: ctx.client_id,
        params_summary: summarizeParams('process', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      return okResult(res);
    }
    if (action === 'ports') {
      const res = await listPorts({ port: args.port, filter: args.filter, limit: args.limit });
      await audit.log({
        event: 'tool_call',
        tool: 'process',
        client_id: ctx.client_id,
        params_summary: summarizeParams('process', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      return okResult(res);
    }
    if (action === 'kill') {
      const approvalRes = await approval.requestApproval({
        tool: 'process',
        action: 'kill',
        title: `Kill process pid=${args.pid}`,
        summary: `signal=${args.signal || 'SIGTERM'} (restricted to current user)`,
        risk_level: 'high_risk',
        risk_reasons: ['process termination'],
      });
      if (!approvalRes.approved) {
        await audit.log({
          event: 'tool_call',
          tool: 'process',
          client_id: ctx.client_id,
          params_summary: summarizeParams('process', args),
          decision: approvalRes.decision,
          approver_channel: approvalRes.channel,
          duration_ms: Date.now() - start,
        });
        return errResult(`process kill denied (${approvalRes.decision})`);
      }
      const res = await killUserProcess({ pid: args.pid, signal: args.signal });
      await audit.log({
        event: 'tool_call',
        tool: 'process',
        client_id: ctx.client_id,
        params_summary: summarizeParams('process', args),
        decision: approvalRes.decision,
        approver_channel: approvalRes.channel,
        duration_ms: Date.now() - start,
      });
      return okResult(res);
    }
    throw new Error(`unsupported process action: ${action}`);
  }

  async function handleClipboard(args, ctx) {
    const start = Date.now();
    if (!clipboard) throw new Error('clipboard manager is not initialized');
    const action = args.action || 'read';
    if (action === 'read') {
      const res = await clipboard.read();
      await audit.log({
        event: 'tool_call',
        tool: 'clipboard',
        client_id: ctx.client_id,
        params_summary: summarizeParams('clipboard', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      return okResult(res);
    }
    if (action === 'write') {
      const approvalRes = await approval.requestApproval({
        tool: 'clipboard',
        action: 'write',
        title: 'Write system clipboard',
        summary: `${Buffer.byteLength(String(args.text ?? ''), 'utf8')} bytes`,
        detail: String(args.text ?? '').slice(0, 1000),
        risk_level: 'normal',
      });
      if (!approvalRes.approved) {
        await audit.log({
          event: 'tool_call',
          tool: 'clipboard',
          client_id: ctx.client_id,
          params_summary: summarizeParams('clipboard', args),
          decision: approvalRes.decision,
          approver_channel: approvalRes.channel,
          duration_ms: Date.now() - start,
        });
        return errResult(`clipboard write denied (${approvalRes.decision})`);
      }
      const res = await clipboard.write(args.text);
      await audit.log({
        event: 'tool_call',
        tool: 'clipboard',
        client_id: ctx.client_id,
        params_summary: summarizeParams('clipboard', args),
        decision: approvalRes.decision,
        approver_channel: approvalRes.channel,
        duration_ms: Date.now() - start,
      });
      return okResult(res);
    }
    throw new Error(`unsupported clipboard action: ${action}`);
  }

  async function handleCron(args, ctx) {
    const start = Date.now();
    if (!cronScheduler) throw new Error('cron scheduler is not initialized');
    const action = args.action || 'list';
    if (action === 'list') {
      const jobs = cronScheduler.listJobs();
      await audit.log({
        event: 'tool_call',
        tool: 'cron',
        client_id: ctx.client_id,
        params_summary: summarizeParams('cron', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      return okResult({ count: jobs.length, jobs });
    }
    if (action === 'add') {
      const approvalRes = await approval.requestApproval({
        tool: 'cron',
        action: 'add',
        title: `Add cron job: ${args.name || args.schedule}`,
        summary: `schedule=${args.schedule} cwd=${args.cwd || '(default)'}`,
        detail: String(args.command || ''),
        risk_level: 'normal',
      });
      if (!approvalRes.approved) {
        return errResult(`cron add denied (${approvalRes.decision})`);
      }
      const job = await cronScheduler.addJob({
        name: args.name,
        schedule: args.schedule,
        command: args.command,
        cwd: args.cwd,
      });
      await audit.log({
        event: 'tool_call',
        tool: 'cron',
        client_id: ctx.client_id,
        params_summary: summarizeParams('cron', args),
        decision: approvalRes.decision,
        approver_channel: approvalRes.channel,
        duration_ms: Date.now() - start,
      });
      return okResult({ ok: true, job });
    }
    if (action === 'remove') {
      if (!args.id) throw new Error('cron remove requires id');
      const res = await cronScheduler.removeJob(args.id);
      await audit.log({
        event: 'tool_call',
        tool: 'cron',
        client_id: ctx.client_id,
        params_summary: summarizeParams('cron', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      if (!res.found) return errResult(`unknown cron job id: ${args.id}`);
      return okResult({ ok: true, removed: res.removed });
    }
    if (action === 'enable' || action === 'disable') {
      if (!args.id) throw new Error(`cron ${action} requires id`);
      const job = await cronScheduler.setEnabled(args.id, action === 'enable');
      if (!job) return errResult(`unknown cron job id: ${args.id}`);
      await audit.log({
        event: 'tool_call',
        tool: 'cron',
        client_id: ctx.client_id,
        params_summary: summarizeParams('cron', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
      });
      return okResult({ ok: true, job });
    }
    if (action === 'run_now') {
      if (!args.id) throw new Error('cron run_now requires id');
      const job = await cronScheduler.runNow(args.id);
      await audit.log({
        event: 'tool_call',
        tool: 'cron',
        client_id: ctx.client_id,
        params_summary: summarizeParams('cron', args),
        decision: 'auto_allowed',
        approver_channel: 'policy',
        duration_ms: Date.now() - start,
        exit_code: job.last_exit_code ?? null,
      });
      return okResult({ ok: true, job });
    }
    throw new Error(`unsupported cron action: ${action}`);
  }

  async function handleBrowser(args, ctx) {
    const start = Date.now();
    if (!browser) throw new Error('browser controller is not initialized');
    const action = args.action || 'status';
    const mutating = ['click', 'type', 'eval', 'launch', 'close'].includes(action);
    let approvalRes = { approved: true, decision: 'auto_allowed', channel: 'policy' };
    if (mutating) {
      approvalRes = await approval.requestApproval({
        tool: 'browser',
        action,
        title: `Browser ${action}`,
        summary: `profile=${args.profile || config.browser.default_profile}`,
        detail: JSON.stringify(summarizeParams('browser', args)),
        risk_level: action === 'eval' ? 'high_risk' : 'normal',
      });
      if (!approvalRes.approved) {
        return errResult(`browser ${action} denied (${approvalRes.decision})`);
      }
    }
    const out = await browser.execute(args);
    await audit.log({
      event: 'tool_call',
      tool: 'browser',
      client_id: ctx.client_id,
      params_summary: summarizeParams('browser', args),
      decision: approvalRes.decision,
      approver_channel: approvalRes.channel,
      duration_ms: Date.now() - start,
    });
    if (out.kind === 'mcp_raw') return out.result;
    if (out.kind === 'image') {
      return {
        isError: false,
        content: [
          { type: 'image', data: out.data, mimeType: out.mimeType },
          { type: 'text', text: JSON.stringify(out.meta, null, 2) },
        ],
      };
    }
    return okResult(out.data);
  }

  async function dispatch(name, args = {}, ctx = {}) {
    try {
      switch (name) {
        case 'read':
          return await handleRead(args, ctx);
        case 'write':
          return await handleWrite(args, ctx);
        case 'edit':
          return await handleEdit(args, ctx);
        case 'bash':
          return await handleBash(args, ctx);
        case 'search':
          return await handleSearch(args, ctx);
        case 'process':
          return await handleProcess(args, ctx);
        case 'clipboard':
          return await handleClipboard(args, ctx);
        case 'cron':
          return await handleCron(args, ctx);
        case 'browser':
          return await handleBrowser(args, ctx);
        default:
          return errResult(`unknown tool: ${name}`);
      }
    } catch (err) {
      await audit.log({
        event: 'tool_call',
        tool: name,
        client_id: ctx.client_id ?? null,
        params_summary: summarizeParams(name, args),
        decision: 'denied_policy',
        approver_channel: 'policy',
        error: err.message,
      });
      return errResult(err.message);
    }
  }

  return { tools: TOOL_DEFINITIONS, dispatch };
}
