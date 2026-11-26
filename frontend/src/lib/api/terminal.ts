import { apiRequest } from "./client";
import type { CommandRequest, TerminalResponse } from "@/types/api";

export function executeTerminalCommand(
  req: CommandRequest
): Promise<TerminalResponse> {
  return apiRequest<TerminalResponse>("/terminal/execute", {
    method: "POST",
    body: req,
    timeoutMs: 30_000,
  });
}
