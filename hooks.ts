import { definePlugin } from "@capy/plugin-sdk";
import config from "./config.ts";
import { checkToolAccess, createAccessPolicy } from "./path-policy.ts";

export default definePlugin({
  name: "file-access-guard",
  hooks: {
    beforeTool: [
      {
        id: "file-access-guard",
        description: "Blocks file access outside the directories configured in config.ts",
        match: ["bash", "edit", "write", "apply_patch", "read", "pr.create"],
        timeoutSeconds: 30,
        onFailure: "block",
        run(event) {
          const policy = createAccessPolicy({
            cwd: process.cwd(),
            allowedDirectories: config.allowedDirectories,
          });
          return checkToolAccess(event.tool, event.input, policy);
        },
      },
    ],
  },
});
