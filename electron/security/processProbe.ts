import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

// ============================================================================
// BrowseNest Live Browser Process & Exclusive Lockfile Detector
// Prevents Startup Crash Guard from ever deleting a runtime directory that is
// still actively used by a surviving browser process after a manager crash!
// ============================================================================

export function isProcessAliveMatchingHint(
  pid: number | undefined,
  expectedExeName?: string,
): boolean {
  if (!pid || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }

  // Fast POSIX/Windows signal-0 existence check
  try {
    process.kill(pid, 0);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ESRCH') {
      return false;
    }
    // EPERM means process exists under another privilege token -> treat conservatively as alive!
    if (code === 'EPERM' && !expectedExeName) {
      return true;
    }
  }

  if (!expectedExeName) {
    return true;
  }

  // Verify process executable image name on Windows so recycled PIDs from unrelated OS tasks don't false-match,
  // while if tasklist fails for any reason we fail SAFE (assume alive -> do not delete!)
  if (process.platform === 'win32') {
    try {
      const res = spawnSync(
        'tasklist.exe',
        ['/FI', `PID eq ${pid}`, '/FO', 'CSV', '/NH'],
        { timeout: 3000, encoding: 'utf8', windowsHide: true },
      );
      if (res.status === 0 && typeof res.stdout === 'string') {
        const out = res.stdout.trim();
        if (!out || out.startsWith('INFO:') || !out.includes(`"${pid}"`)) {
          return false;
        }
        return out.toLowerCase().includes(expectedExeName.toLowerCase());
      }
    } catch {
      // Conservative fail-safe: treat as still alive so data is never destroyed
      return true;
    }
  }

  return true;
}

/**
 * Checks if Chromium (`lockfile`), Firefox (`parent.lock`), or an active holder
 * currently holds an OS-level exclusive share-none file lock inside `userDataDir`.
 */
export function isProfileDirectoryActivelyLocked(userDataDir: string): boolean {
  if (!fs.existsSync(userDataDir)) return false;

  const lockCandidates = [
    path.join(userDataDir, 'lockfile'),      // Chromium Windows exclusive lock
    path.join(userDataDir, 'parent.lock'),   // Firefox Windows exclusive lock
    path.join(userDataDir, '.bn_live.lock'), // BrowseNest / test holder lock
  ];

  for (const candidate of lockCandidates) {
    if (!fs.existsSync(candidate)) continue;
    try {
      // On Windows, opening an exclusively-locked browser lockfile for read-write throws EBUSY / EPERM
      const fd = fs.openSync(candidate, 'r+');
      fs.closeSync(fd);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EBUSY' || code === 'EPERM' || code === 'EACCES') {
        return true;
      }
    }
  }

  // On POSIX, Chromium creates SingletonLock as a symlink `<hostname>-<pid>`
  const singletonSym = path.join(userDataDir, 'SingletonLock');
  try {
    const lst = fs.lstatSync(singletonSym);
    if (lst.isSymbolicLink()) {
      const target = fs.readlinkSync(singletonSym);
      const pidMatch = target.match(/-(\d+)$/);
      if (pidMatch) {
        const pid = Number.parseInt(pidMatch[1], 10);
        if (isProcessAliveMatchingHint(pid)) return true;
      }
    }
  } catch {
    // No SingletonLock symlink
  }

  return false;
}
