const version = process.versions.node
if (version.split('.')[0] !== '24') {
  console.error('Required runtime: Node.js 24.x. Detected: Node.js ' + version +
    '. Install Node.js 24 in your account, place its bin directory first on PATH and reopen the Launcher.')
  process.exitCode = 1
} else {
  await import('./launcher/main.js')
}
