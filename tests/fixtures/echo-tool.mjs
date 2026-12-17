import { spawn } from 'node:child_process'

const mode = process.argv[2]
const rest = process.argv.slice(3)

function out(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`)
}

if (mode === 'echo') {
  out({ argv: rest, env: process.env, cwd: process.cwd() })
} else if (mode === 'exit') {
  process.stdout.write(`OUT:${rest.join(',')}`)
  process.stderr.write(`ERR:${rest.join(',')}`)
  process.exitCode = Number(rest[0] ?? 0)
} else if (mode === 'exit-code') {
  process.stdout.write('stdout-data')
  process.stderr.write('stderr-data')
  process.exit(Number(rest[0] ?? 1))
} else if (mode === 'flood') {
  const size = Number(rest[0] ?? 100000)
  process.stdout.write('a'.repeat(size))
  process.stderr.write('b'.repeat(size))
} else if (mode === 'hang') {
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
    stdio: 'ignore'
  })
  out({ pid: process.pid, childPid: child.pid })
  setInterval(() => {}, 1000)
} else if (mode === 'env') {
  out({ keys: Object.keys(process.env).sort(), env: process.env })
} else {
  out({ argv: rest })
}
