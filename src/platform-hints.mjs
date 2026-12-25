/**
 * Returns clear, cross-platform installation hints for optional OS tools.
 * Never throws or leaks raw ENOENT stack traces to end users.
 */
export function formatMissingToolHint(kind, platform = process.platform) {
  switch (kind) {
    case 'clipboard': {
      if (platform === 'darwin') {
        return 'clipboard tool unavailable (macOS includes pbcopy/pbpaste in /usr/bin; check PATH).';
      }
      if (platform === 'win32') {
        return 'clipboard tool unavailable (requires powershell.exe with Get-Clipboard / Set-Clipboard; check PATH).';
      }
      return [
        'no clipboard backend found on Linux. Install one of:',
        '  Debian/Ubuntu: sudo apt install xclip   (or: sudo apt install wl-clipboard)',
        '  Fedora/RHEL:   sudo dnf install xclip   (or: sudo dnf install wl-clipboard)',
        '  Arch:          sudo pacman -S xclip     (or: sudo pacman -S wl-clipboard)',
      ].join('\n');
    }

    case 'pdftotext': {
      if (platform === 'darwin') {
        return 'pdftotext is not installed (using pure-JS fallback). For best PDF extraction run: brew install poppler';
      }
      if (platform === 'win32') {
        return 'pdftotext is not installed (using pure-JS fallback). For best PDF extraction run: winget install oschwartz10612.Poppler  (or: choco install poppler)';
      }
      return [
        'pdftotext is not installed (using pure-JS fallback). For best PDF extraction install poppler-utils:',
        '  Debian/Ubuntu: sudo apt install poppler-utils',
        '  Fedora/RHEL:   sudo dnf install poppler-utils',
        '  Arch:          sudo pacman -S poppler',
      ].join('\n');
    }

    case 'ports': {
      if (platform === 'darwin') {
        return 'port inspection tool unavailable (macOS includes lsof in /usr/sbin/lsof; check PATH).';
      }
      if (platform === 'win32') {
        return 'port inspection tool unavailable (requires netstat in System32; check PATH).';
      }
      return [
        'no port inspection tool found on Linux (need ss or lsof). Install:',
        '  Debian/Ubuntu: sudo apt install iproute2 lsof',
        '  Fedora/RHEL:   sudo dnf install iproute lsof',
        '  Arch:          sudo pacman -S iproute2 lsof',
      ].join('\n');
    }

    case 'tailscale_funnel': {
      if (platform === 'darwin') {
        return 'tailscale CLI not found. Install Tailscale: brew install --cask tailscale  (then enable Funnel in your tailnet ACL).';
      }
      if (platform === 'win32') {
        return 'tailscale CLI not found. Install Tailscale: winget install tailscale.tailscale  (then enable Funnel in your tailnet ACL).';
      }
      return 'tailscale CLI not found. Install Tailscale from https://tailscale.com/download/linux (then run `tailscale up` and enable Funnel).';
    }

    case 'cloudflare_tunnel': {
      if (platform === 'darwin') {
        return 'cloudflared not found. Install: brew install cloudflared  (then run: cloudflared tunnel --url http://127.0.0.1:<port>).';
      }
      if (platform === 'win32') {
        return 'cloudflared not found. Install: winget install Cloudflare.cloudflared  (then run: cloudflared tunnel --url http://127.0.0.1:<port>).';
      }
      return 'cloudflared not found. Install from https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/ (then run: cloudflared tunnel --url http://127.0.0.1:<port>).';
    }

    case 'ngrok': {
      if (platform === 'darwin') {
        return 'ngrok not found. Install: brew install ngrok  (then run: ngrok http <port>).';
      }
      if (platform === 'win32') {
        return 'ngrok not found. Install: winget install Ngrok.Ngrok  (then run: ngrok http <port>).';
      }
      return 'ngrok not found. Install from https://ngrok.com/download (then run: ngrok http <port>).';
    }

    default:
      return `required system tool "${kind}" is not installed on ${platform}.`;
  }
}
