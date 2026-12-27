import { execSync, execFileSync } from 'child_process';
const BASE = 'main';
export const branch = (folder: string) => execFileSync('git', ['-C', folder, 'branch']);
export const base = (folder: string) => execSync(`git log ${BASE}`, { cwd: folder });
export function quoted(folder: string) { return execSync(`git -C ${shellQuote(folder)} status`); }
