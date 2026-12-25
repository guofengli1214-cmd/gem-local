#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AuditLogger } from '../src/audit.mjs';
import { loadConfig } from '../src/config.mjs';
import { OAuthStore } from '../src/oauth/store.mjs';
import { createGemLocalServer, formatStartupBanner } from '../src/server.mjs';
import { installService, serviceStatus, uninstallService } from '../src/service.mjs';
import { ProcessSupervisor, TunnelWatchdog } from '../src/supervisor.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const DEFAULT_CONFIG = path.join(ROOT_DIR, 'config.json');

function getArgValue(args, flag, fallback) {
  const idx = args.indexOf(flag);
  if (idx >= 0 && args[idx + 1]) return args[idx + 1];
  return fallback;
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'start';
  const configPath = path.resolve(getArgValue(args, '--config', process.env.GEM_LOCAL_CONFIG || DEFAULT_CONFIG));

  if (cmd === 'start') {
    const server = await createGemLocalServer({
      configPath,
      enableTty: true,
      enableNotify: true,
      logRequests: true,
    });
    const pairing = await server.oauthStore.createPairingCode(600);
    console.log(formatStartupBanner(server, pairing));

    const shutdown = async (sig) => {
      console.log(`\nReceived ${sig}, shutting down...`);
      await server.close();
      process.exit(0);
    };
    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    return;
  }

  if (cmd === 'supervise') {
    const config = await loadConfig(configPath);
    const audit = new AuditLogger(config.auditPath);
    await audit.init();

    const childArgs = [path.join(ROOT_DIR, 'bin', 'gem-local.mjs'), 'start', '--config', configPath];
    const supervisor = new ProcessSupervisor({
      args: childArgs,
      cwd: ROOT_DIR,
      config,
      audit,
    });
    const watchdog = new TunnelWatchdog({ config, audit });

    supervisor.start();
    watchdog.start();

    const shutdown = async (sig) => {
      console.log(`\n[supervisor] received ${sig}, stopping...`);
      watchdog.stop();
      await supervisor.stop();
      process.exit(0);
    };
    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    return;
  }

  if (cmd === 'service') {
    const sub = args[1] || 'status';
    const platform = getArgValue(args, '--platform', process.platform);
    const outputDir = getArgValue(args, '--output-dir', undefined);
    const activate = !args.includes('--no-activate');

    if (sub === 'install') {
      const res = await installService({
        platform,
        rootDir: ROOT_DIR,
        configPath,
        outputDir,
        activate,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (sub === 'uninstall') {
      const res = await uninstallService({
        platform,
        outputDir,
        activate,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (sub === 'status') {
      const res = await serviceStatus({
        platform,
        outputDir,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.error(`Unknown service action: ${sub}`);
    process.exit(1);
  }

  const config = await loadConfig(configPath);
  const store = new OAuthStore(config.oauthStorePath, config.pairingPath);
  await store.load();

  if (cmd === 'pair') {
    const ttl = Number(getArgValue(args, '--ttl', '600'));
    const pairing = await store.createPairingCode(Math.max(60, Math.min(3600, ttl || 600)));
    console.log(`Pairing Code: ${pairing.code}`);
    console.log(`Expires At:   ${new Date(pairing.expires_at).toISOString()}`);
    return;
  }

  if (cmd === 'init-client') {
    const name = getArgValue(args, '--name', 'Gemini Web');
    const redirectUri = getArgValue(args, '--redirect-uri', config.oauth.allowed_redirect_uris[0]);
    const method = getArgValue(args, '--auth-method', 'client_secret_post');
    const { client, client_secret } = await store.registerClient({
      client_name: name,
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: method,
      dynamic: false,
    });
    console.log('Static OAuth Client created (secret is shown ONCE, only SHA-256 hash is stored):');
    console.log(`  client_id:     ${client.client_id}`);
    if (client_secret) console.log(`  client_secret: ${client_secret}`);
    console.log(`  redirect_uri:  ${redirectUri}`);
    console.log(`  auth_method:   ${client.token_endpoint_auth_method}`);
    return;
  }

  if (cmd === 'revoke-all') {
    await store.revokeAll();
    console.log('All access tokens, refresh tokens, and auth codes have been revoked.');
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  console.error('Usage: gem-local <start|supervise|service|pair|init-client|revoke-all> [--config <path>]');
  process.exit(1);
}

main().catch((err) => {
  console.error(`gem-local error: ${err.message}`);
  process.exit(1);
});
