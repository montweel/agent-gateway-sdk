export declare const TOOLS_USAGE = "Usage: agent-gateway-sdk tools list | tools diff <server-id> <tool> | tools approve <server-id> <tool> --hash <hash>   [--data-dir <dir>]";
/** Returns the process exit code. */
export declare function toolsCommand(argv: string[]): Promise<number>;
