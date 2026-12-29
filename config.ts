export interface FileAccessGuardConfig {
  allowedDirectories: string[];
}

const config: FileAccessGuardConfig = {
  // "${workspace}" resolves to the agent's current working directory.
  allowedDirectories: [
    "${workspace}",
  ],
};

export default config;
