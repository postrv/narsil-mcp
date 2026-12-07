#!/usr/bin/env node

/**
 * Post-install script for narsil-mcp npm package
 * Downloads pre-built binary from GitHub releases
 */

const https = require("https");
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");
const { createHash } = require("node:crypto");

const PACKAGE_VERSION = require("./package.json").version;
const REPO = "postrv/narsil-mcp";
const BINARY_NAME = process.platform === "win32" ? "narsil-mcp.exe" : "narsil-mcp";

// Map Node.js platform/arch to Rust target artifacts
function getTargetInfo() {
  const platform = process.platform;
  const arch = process.arch;

  const targets = {
    "darwin-x64": {
      artifact: "macos-x86_64",
      extension: "tar.gz",
    },
    "darwin-arm64": {
      artifact: "macos-aarch64",
      extension: "tar.gz",
    },
    "linux-x64": {
      artifact: "linux-x86_64",
      extension: "tar.gz",
    },
    "linux-arm64": {
      artifact: "linux-aarch64",
      extension: "tar.gz",
    },
    "win32-x64": {
      artifact: "windows-x86_64",
      extension: "zip",
    },
  };

  const key = `${platform}-${arch}`;
  const target = targets[key];

  if (!target) {
    console.error(`Unsupported platform: ${platform}-${arch}`);
    console.error("Supported platforms: darwin-x64, darwin-arm64, linux-x64, linux-arm64, win32-x64");
    console.error("\nYou can build from source instead:");
    console.error("  cargo install narsil-mcp");
    process.exit(1);
  }

  return target;
}

// Download file with redirect handling
function download(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    const request = https.get(url, { headers: { "User-Agent": "narsil-mcp-npm" } }, (response) => {
      if (response.statusCode >= 300 && response.statusCode < 400 && response.headers.location) {
        response.resume();
        if (redirects >= 5) return reject(new Error("Too many download redirects"));
        return resolve(download(new URL(response.headers.location, url), redirects + 1));
      }
      if (response.statusCode !== 200) {
        response.resume();
        return reject(new Error(`Download failed: HTTP ${response.statusCode}`));
      }
      const chunks = [];
      response.on("data", chunk => chunks.push(chunk));
      response.on("end", () => resolve(Buffer.concat(chunks)));
      response.on("error", reject);
    });
    request.on("error", reject);
    request.setTimeout(60000, () => request.destroy(new Error("Download timed out")));
  });
}

async function main() {
  console.log(`Installing narsil-mcp v${PACKAGE_VERSION}...`);

  const target = getTargetInfo();
  const binDir = path.join(__dirname, "vendor");
  const binaryPath = path.join(binDir, BINARY_NAME);

  // Create bin directory
  if (!fs.existsSync(binDir)) {
    fs.mkdirSync(binDir, { recursive: true });
  }

  // Build download URL
  const assetName = `narsil-mcp-v${PACKAGE_VERSION}-${target.artifact}.${target.extension}`;
  const downloadUrl = `https://github.com/${REPO}/releases/download/v${PACKAGE_VERSION}/${assetName}`;

  console.log(`Downloading from: ${downloadUrl}`);

  try {
    const [buffer, checksum] = await Promise.all([download(downloadUrl), download(downloadUrl + ".sha256")]);
    const expected = checksum.toString("utf8").trim().split(/\s+/)[0].toLowerCase();
    if (createHash("sha256").update(buffer).digest("hex") !== expected) {
      throw new Error("Release archive checksum mismatch");
    }
    const staging = fs.mkdtempSync(path.join(binDir, ".install-"));
    try {
      const archive = path.join(staging, assetName);
      fs.writeFileSync(archive, buffer);
      // Windows ships bsdtar, which accepts ZIP as well as tar.gz archives.
      let tar = "tar";
      if (process.platform === "win32") {
        const windowsDir = process.env.SystemRoot || process.env.windir;
        if (!windowsDir || !path.isAbsolute(windowsDir)) throw new Error("Cannot locate Windows System32 (SystemRoot or windir)");
        tar = path.join(windowsDir, "System32", "tar.exe");
      }
      execFileSync(tar, ["-xf", archive, "-C", staging, BINARY_NAME], { stdio: "pipe" });
      const candidate = path.join(staging, BINARY_NAME);
      if (!fs.lstatSync(candidate).isFile()) throw new Error("Missing native executable in release archive");
      fs.chmodSync(candidate, 0o755);
      const version = execFileSync(candidate, ["--version"], { encoding: "utf8", timeout: 10000 }).trim();
      if (version !== `narsil-mcp ${PACKAGE_VERSION}`) throw new Error(`Unexpected executable version: ${version}`);
      fs.renameSync(candidate, binaryPath);
      console.log(`Installed: ${version}`);
    } finally {
      fs.rmSync(staging, { recursive: true, force: true });
    }

    // Print quick start guide
    printQuickStart();
  } catch (err) {
    console.error(`\nInstallation failed: ${err.message}`);
    console.error("\nAlternative installation methods:");
    console.error("  1. Shell installer:  curl -fsSL https://raw.githubusercontent.com/postrv/narsil-mcp/main/install.sh | bash");
    console.error("  2. Build from source: cargo install narsil-mcp");
    console.error("  3. Download manually: https://github.com/postrv/narsil-mcp/releases");
    process.exit(1);
  }
}

function printQuickStart() {
  console.log(`
================================================================================
                        narsil-mcp installed successfully!
================================================================================

QUICK START - Claude Code:

  1. Create .mcp.json in your project root:

     {
       "mcpServers": {
         "narsil-mcp": {
           "command": "narsil-mcp",
           "args": ["--repos", ".", "--git", "--call-graph"]
         }
       }
     }

  2. Start Claude Code in your project directory

ALTERNATIVE - Claude Desktop / Cursor / Windsurf:

  See: https://github.com/postrv/narsil-mcp#mcp-configuration

DOCUMENTATION: https://github.com/postrv/narsil-mcp
================================================================================
`);
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
