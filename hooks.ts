import fs from "node:fs";
import path from "node:path";
import { definePlugin } from "@capy/plugin-sdk";
import { checkToolAccess, createAccessPolicy } from "./path-policy.ts";

const DEFAULT_ALLOWED_DIRECTORIES = ["${workspace}"];

type LoadResult = { allowedDirectories: string[] } | { error: string };

function loadConfig(pluginDataDir: string): LoadResult {
  const file = path.join(pluginDataDir, "allowed-directories.json");
  let raw: string;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      try {
        fs.mkdirSync(pluginDataDir, { recursive: true });
        fs.writeFileSync(file, `${JSON.stringify({ allowedDirectories: DEFAULT_ALLOWED_DIRECTORIES }, null, 2)}\n`);
      } catch {
        // Falling back to the built-in defaults when the example cannot be written.
      }
      return { allowedDirectories: DEFAULT_ALLOWED_DIRECTORIES };
    }
    return { error: `file-access-guard: unable to read ${file}: ${(error as Error).message}` };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    return { error: `file-access-guard: invalid JSON in ${file}: ${(error as Error).message}` };
  }
  const directories = (parsed as { allowedDirectories?: unknown } | null)?.allowedDirectories;
  if (!Array.isArray(directories) || directories.some((entry) => typeof entry !== "string")) {
    return { error: `file-access-guard: ${file} must contain an allowedDirectories array of strings.` };
  }
  return { allowedDirectories: directories };
}

export default definePlugin({
  name: "file-access-guard",
  hooks: {
    beforeTool: [
      {
        id: "file-access-guard",
        description: "Blocks file access outside the directories configured in allowed-directories.json",
        match: ["bash", "edit", "write", "apply_patch", "read", "pr.create"],
        timeoutSeconds: 30,
        onFailure: "block",
        run(event, ctx) {
          const loaded = loadConfig(ctx.pluginDataDir);
          if ("error" in loaded) return { block: loaded.error };
          const policy = createAccessPolicy({
            cwd: process.cwd(),
            allowedDirectories: loaded.allowedDirectories,
          });
          return checkToolAccess(event.tool, event.input, policy);
        },
      },
    ],
  },
});
