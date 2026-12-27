import { execSync } from 'child_process';
export const branch = (folder: string) =>
  execSync(`git -C "${folder}" branch`);                             // expect: SAST-CMDI-002
export function remote(folder: string) {
  return execSync('git remote -v ' + folder);                        // expect: SAST-CMDI-002
}
