// The part of opencode's plugin API this package uses (packages/plugin/src/promise in opencode v2.3.0).
// opencode provides the module at run time; these declarations only serve type checking.
declare module "@opencode/plugin" {
	export interface Registration {
		dispose(): Promise<void>;
	}
	export interface PluginContext {
		readonly app: { name: string; version: string; channel: string };
		readonly location: { directory: string; project?: { id: string } };
		readonly options: Readonly<Record<string, any>>;
		readonly agent: { transform(cb: (editor: any) => void): Promise<Registration> };
		readonly command: { transform(cb: (editor: any) => void): Promise<Registration> };
		readonly tool: {
			transform(cb: (editor: any) => void): Promise<Registration>;
			hook(name: "execute.before" | "execute.after", cb: (event: any) => Promise<void> | void): Promise<Registration>;
			list(): Promise<readonly any[]>;
		};
		readonly session: {
			hook(name: string, cb: (event: any) => Promise<void> | void): Promise<Registration>;
			create(input: any): Promise<any>;
			get(input: { sessionID: string }): Promise<any>;
			prompt(input: any): Promise<any>;
			synthetic(input: any): Promise<any>;
			interrupt(input: { sessionID: string; resume?: boolean }): Promise<any>;
			remove(input: { sessionID: string }): Promise<any>;
			update(input: any): Promise<void>;
			context(input: { sessionID: string }): Promise<any>;
			switchAgent(input: { sessionID: string; agent: string }): Promise<void>;
		};
		readonly permission: { hook(name: "evaluate", cb: (event: any) => Promise<void> | void): Promise<Registration> };
		readonly shell: { hook(name: "create.before", cb: (event: any) => Promise<void> | void): Promise<Registration> };
		readonly model: { list(input?: any): Promise<any> };
		readonly rpc: { register(definition: any, handlers: Record<string, (input: any) => Promise<any>>): Promise<Registration> };
		readonly event: { subscribe(options?: any): AsyncIterable<any> };
		readonly experimental: { generate: { text(input: { prompt: string; model?: any }): Promise<{ text: string }> } };
	}
	export namespace Plugin {
		export interface Definition {
			readonly id: string;
			readonly setup: (ctx: PluginContext) => Promise<(() => Promise<void> | void) | void> | (() => Promise<void> | void) | void;
		}
		export function define(plugin: Definition): Definition;
	}
}
