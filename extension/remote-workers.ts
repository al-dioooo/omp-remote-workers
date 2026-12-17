import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { stripVTControlCharacters } from "node:util";
import type { ExtensionAPI, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import { UiNode, batch, signal } from "@oh-my-pi/pi-tui";

const TOOL = "remote_worker";
// Persisted session entry types. Keep them stable: they hold each session's subscription and report cursor.
const WATCH = "evergarden.omp.worker-subscription.v1";
const REPORT = "evergarden.omp.worker-reports.v1";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MODEL = /^[^/\s\x00-\x1f\x7f]+\/[^\s\x00-\x1f\x7f]+$/;
const POLL_MS = 10_000;
const SSH = ["-T", "-S", "none", "-o", "BatchMode=yes", "-o", "ConnectTimeout=7", "-o", "StrictHostKeyChecking=yes",
	"-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no"];
const BROKER = [".local/lib/omp-remote/worker.py"];
// An SSH alias or [user@]host; never an option (a leading "-" would be parsed as one).
const HOST = /^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9_][A-Za-z0-9._-]*$/;

interface Config { host: string; label: string; rules: string }
const CONFIG_PATH = process.env.OMP_REMOTE_WORKERS_CONFIG
	|| join(process.env.PI_CODING_AGENT_DIR || join(homedir(), ".omp", "agent"), "remote-workers.json");
function loadConfig(): Config | string {
	let raw: unknown;
	try { raw = JSON.parse(readFileSync(CONFIG_PATH, "utf8")); } catch (e) {
		return (e as NodeJS.ErrnoException).code === "ENOENT" ? `Create ${CONFIG_PATH} with {"host": "<ssh alias>"}.` : `${CONFIG_PATH} is not valid JSON.`;
	}
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) return `${CONFIG_PATH} must hold a JSON object.`;
	const { host, label, rules } = raw as Dict;
	if (typeof host !== "string" || !HOST.test(host)) return `${CONFIG_PATH}: "host" must be an SSH alias or [user@]host.`;
	if (label !== undefined && (typeof label !== "string" || !label.trim() || /[\x00-\x1f]/.test(label))) return `${CONFIG_PATH}: "label" must be a one-line string.`;
	if (rules !== undefined && typeof rules !== "string") return `${CONFIG_PATH}: "rules" must be a string.`;
	return { host, label: label?.trim() || host, rules: rules?.trim() ?? "" };
}
let config: Config = { host: "", label: "Remote host", rules: "" };

type Dict = Record<string, unknown>;
class PublicError extends Error {}
const invalid = () => new PublicError(`Invalid ${config.label} broker response; no cursor was advanced.`);
function object(value: unknown): Dict {
	if (!value || typeof value !== "object" || Array.isArray(value)) throw invalid();
	return value as Dict;
}
function string(value: unknown): string {
	if (typeof value !== "string") throw invalid();
	return value;
}
function uuid(value: unknown): string {
	if (typeof value !== "string" || !UUID.test(value)) throw invalid();
	return value;
}
function publicText(value: unknown) {
	return stripVTControlCharacters(string(value)).replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "");
}
function diagnostic(value: unknown) {
	// Broker errors are fixed public diagnostics, never subprocess output or provider exceptions.
	if (typeof value !== "string" || !value || value.length > 512 || /[\r\n]/.test(value)) throw invalid();
	return publicText(value);
}

function request(body: Dict, signal: AbortSignal): Promise<Dict> {
	if (signal.aborted) return Promise.reject(new PublicError(`${config.label} request cancelled.`));
	const timeout = body.action === "start" ? 75_000 : body.action === "reports" || body.action === "list" ? 20_000 :
		body.action === "stop" ? 35_000 : 60_000;
	const { promise, resolve, reject } = Promise.withResolvers<Dict>();
	// Only fixed argv reaches the SSH command line. Do not forward the calling process's credentials
	// through SendEnv, and do not let stderr, banners, command errors or raw JSON reach the model.
	const ssh = execFile("/usr/bin/ssh", [...SSH, config.host, "python3", ...BROKER], {
		env: { HOME: process.env.HOME, PATH: process.env.PATH, SSH_AUTH_SOCK: process.env.SSH_AUTH_SOCK, LC_ALL: "C" },
		signal, timeout, killSignal: "SIGKILL", maxBuffer: 2 * 1024 * 1024, encoding: "utf8",
	}, (error, stdout) => {
		if (error) return reject(new PublicError(signal.aborted ? `${config.label} request cancelled.` :
			`${config.label} SSH request failed, timed out or exceeded its response limit. Check the SSH alias, host key, login and installed broker.`));
		try {
			const reply = object(JSON.parse(stdout));
			if (reply.ok === false) throw new PublicError(diagnostic(reply.error));
			if (reply.ok !== true) throw invalid();
			resolve(reply);
		} catch (e) { reject(e instanceof PublicError ? e : invalid()); }
	});
	// An interrupted SSH connection can close stdin before the body is written.
	ssh.stdin!.on("error", () => reject(new PublicError(`${config.label} SSH closed before accepting the request.`)));
	ssh.stdin!.end(JSON.stringify(body) + "\n");
	return promise;
}

function worker(raw: unknown) {
	const w = object(raw);
	if (!Array.isArray(w.children)) throw invalid();
	return {
		id: uuid(w.id), cwd: publicText(w.cwd), model: publicText(w.model), status: publicText(w.status),
		children: w.children.map(rawChild => {
			const c = object(rawChild), id = string(c.id);
			// Never normalize an RPC address into a different target (especially the empty/root address).
			if (!id.trim() || publicText(id) !== id || /[\r\n\t]/.test(id)) throw invalid();
			return { id, status: publicText(c.status), ...(c.model == null ? {} : { model: publicText(c.model) }) };
		}), ...(w.error == null ? {} : { error: diagnostic(w.error) }),
	};
}
function stateData(value: unknown, owner: string): Dict | undefined {
	if (value && typeof value === "object" && (value as Dict).owner === owner) return value as Dict;
}
function receipt(ctx: ExtensionContext, owner: string) {
	const entries = ctx.sessionManager.getBranch();
	for (let i = entries.length - 1; i >= 0; --i) {
		const e = entries[i];
		if (e.type !== "custom_message" || e.customType !== REPORT) continue;
		const n = stateData(e.details, owner)?.through;
		if (typeof n === "number" && Number.isSafeInteger(n) && n > 0) return n;
	}
	return 0;
}

interface WorkerSnapshot {
	id: string; status: string; model: string;
	children: { id: string; status: string; model?: string }[];
}
interface Endpoint { id: string; child?: string; status: string; model?: string }
interface TranscriptCursor { offset: number; inode: number; last: string | null }
type AgentRun = Parameters<NonNullable<ExtensionContext["startAgent"]>>[1];
type AppendMessage = Parameters<AgentRun>[0]["append"];
type MirroredMessage = Parameters<AppendMessage>[0];
interface HubRow extends Endpoint {
	abort: AbortController; cancelled: boolean; activity: string;
	setActivity?: (text: string) => void; close?: () => Promise<void>;
	// Remote session transcript mirrored into the Hub row. Draining rows left the roster
	// and get one last transcript read before they are closed.
	append?: AppendMessage; cursor: TranscriptCursor; draining: boolean;
}
const key = (e: Endpoint) => e.child === undefined ? e.id : `${e.id}/${e.child}`;
const label = (e: Endpoint) => e.child === undefined ? `Lead ${e.id}` : `${e.child} (lead ${e.id})`;
const target = (e: Endpoint) => e.child === undefined ? { id: e.id } : { id: e.id, child: e.child };
interface TreeLine { id: string; text: string; endpoint?: Endpoint }
function treeLines(workers: WorkerSnapshot[]): TreeLine[] {
	const lines: TreeLine[] = [];
	for (const w of workers) {
		const lead = { id: w.id, model: w.model, status: w.status };
		lines.push({ id: w.id, text: `Lead ${w.id}  ·  ${w.status}`, endpoint: lead });
		interface Branch { children: Map<string, Branch>; endpoint?: Endpoint }
		const root: Branch = { children: new Map() };
		for (const c of w.children) {
			if (c.status !== "running") continue;
			let node = root;
			for (const part of c.id.split(".")) {
				let next = node.children.get(part);
				if (!next) node.children.set(part, next = { children: new Map() });
				node = next;
			}
			node.endpoint = { id: w.id, child: c.id, model: c.model, status: c.status };
		}
		function visit(node: Branch, path: string, indent: string) {
			const names = [...node.children.keys()].sort();
			for (const [i, name] of names.entries()) {
				const child = node.children.get(name)!, last = i === names.length - 1;
				const address = path ? `${path}.${name}` : name;
				lines.push({ id: `${w.id}/${address}`, endpoint: child.endpoint,
					text: `${indent}${last ? "└─ " : "├─ "}${name}  ·  ${child.endpoint?.status ?? "ancestor"}` });
				visit(child, address, indent + (last ? "   " : "│  "));
			}
		}
		visit(root, "", "");
	}
	return lines;
}
const ENTRY = /^[A-Za-z0-9_-]{1,64}$/;
const ROLES: Record<string, true> = { user: true, assistant: true, toolResult: true };
function cleanStrings(value: unknown, depth = 0): unknown {
	if (depth > 32) throw invalid();
	if (typeof value === "string") return publicText(value);
	if (Array.isArray(value)) return value.map(v => cleanStrings(v, depth + 1));
	if (value && typeof value === "object") {
		const out: Dict = {};
		for (const [k, v] of Object.entries(value)) out[k] = cleanStrings(v, depth + 1);
		return out;
	}
	return value;
}
function transcriptPage(raw: unknown) {
	if (raw === null) return null;
	const page = object(raw), c = object(page.cursor);
	if (!Array.isArray(page.messages) || typeof page.more !== "boolean") throw invalid();
	if (!Number.isSafeInteger(c.offset) || (c.offset as number) < 0 || !Number.isSafeInteger(c.inode) || (c.inode as number) < 0) throw invalid();
	if (c.last !== null && (typeof c.last !== "string" || !ENTRY.test(c.last))) throw invalid();
	const messages = page.messages.map(m => {
		const msg = object(m);
		if (typeof msg.role !== "string" || !ROLES[msg.role] || !Array.isArray(msg.content)) throw invalid();
		// The broker rebuilds every message from a role whitelist; the runtime checks above cover the shape omp reads.
		return cleanStrings(msg) as unknown as MirroredMessage;
	});
	return { messages, more: page.more, cursor: { offset: c.offset as number, inode: c.inode as number, last: c.last as string | null } };
}
function message(text: string | undefined) {
	if (!text?.trim() || Buffer.byteLength(text) > 32_768) throw new PublicError("steer requires a non-empty message of at most 32 KiB.");
	return text;
}

interface Subscription {
	owner: string; ctx: ExtensionContext; abort: AbortController; watching: boolean; cursor: number;
	cancelTimer?: () => void; reading: boolean; failures: number;
	rows: Map<string, HubRow>; revision: number; refresh: boolean; retryRegistration: number;
	confirmations: Promise<void>;
	roster?: WorkerSnapshot[]; treeChanged?: () => void;
	pending?: { through: number; since: number };
}

export default function remoteWorkers(pi: ExtensionAPI) {
	const loaded = loadConfig();
	const configError = typeof loaded === "string" ? loaded : undefined;
	if (typeof loaded !== "string") config = loaded;
	let active: Subscription | undefined;
	const live = (s: Subscription) => active === s && !s.abort.signal.aborted && s.ctx.sessionManager.getSessionId() === s.owner;
	const current = (s: Subscription, row: HubRow) => live(s) && !row.abort.signal.aborted && s.rows.get(key(row)) === row;
	function retire(s: Subscription, row: HubRow) {
		// Mark stale BEFORE close: the native close cancels the job with an ordinary non-shutdown abort.
		s.rows.delete(key(row));
		row.abort.abort();
		if (!row.cancelled) void row.close?.().catch(() => {});
	}
	function retireTarget(s: Subscription, id: string, child?: string) {
		++s.revision; // A reports request already in flight can still contain this endpoint.
		for (const row of s.rows.values()) {
			if (row.id === id && (child === undefined || row.child === child)) retire(s, row);
		}
	}
	function activity(row: HubRow, offline = false) {
		const text = `${offline ? `${config.label} unavailable; last known` : `${config.label}:`} ${row.status} · ${row.child ?? "lead"}${row.model ? ` · ${row.model}` : ""}`;
		if (row.activity !== text) {
			row.activity = text;
			row.setActivity?.(text);
		}
	}
	function cancelled(s: Subscription, row: HubRow, shutdown: boolean) {
		row.cancelled = true;
		row.setActivity = undefined;
		row.append = undefined;
		if (shutdown || !current(s, row)) return;
		// OMP's /clear and other bulk job cancellations can produce the *same* signal as Hub x.
		// The signal alone is never permission to kill durable remote work. Serialize dialogs;
		// Escape, default selection, headless mode and stale contexts all leave the worker alone.
		s.confirmations = s.confirmations.then(async () => {
			if (!current(s, row)) return;
			try {
				if (s.ctx.mode !== "tui" || !s.ctx.hasUI || !pi.getActiveTools().includes(TOOL)) return;
				const yes = `Stop on ${config.label}`;
				const answer = await s.ctx.ui.select(`Stop ${label(row)} on ${config.label}?`,
					[`Keep running on ${config.label}`, yes], { signal: row.abort.signal });
				if (answer !== yes || !current(s, row) || !pi.getActiveTools().includes(TOOL)) return;
				const reply = await request({ owner: s.owner, action: row.child === undefined ? "stop" : "stop_child", ...target(row) }, row.abort.signal);
				if (uuid(object(reply.worker).id) !== row.id) throw invalid();
				if (current(s, row)) retireTarget(s, row.id, row.child);
			} catch (e) {
				if (current(s, row)) s.ctx.ui.notify(`Stop not confirmed for ${label(row)}. ${e instanceof PublicError ? e.message : "Check the remote worker status."} A live target will reappear when reachable.`, "warning");
			} finally {
				if (current(s, row)) {
					++s.revision;
					retire(s, row); // A failed or declined lead stop must not disturb its children's rows.
				}
				schedule(s, 0);
			}
		});
	}
	async function reconcile(s: Subscription, workers: WorkerSnapshot[], revision: number) {
		if (!s.ctx.startAgent || revision !== s.revision) return;
		const wanted = new Map<string, Endpoint>();
		for (const w of workers) {
			if (!["starting", "running", "idle"].includes(w.status)) continue;
			wanted.set(w.id, { id: w.id, status: w.status, model: w.model });
			for (const c of w.children) {
				if (c.status !== "running") continue;
				const endpoint = { id: w.id, child: c.id, status: c.status, model: c.model };
				wanted.set(key(endpoint), endpoint);
			}
		}
		for (const [id, row] of s.rows) {
			if (wanted.has(id)) continue;
			// A finished child keeps its row for one more poll so its final messages are mirrored.
			if (row.append && !row.cancelled && !row.draining) row.draining = true;
			else if (!row.draining) retire(s, row);
		}
		for (const [id, e] of wanted) {
			const existing = s.rows.get(id);
			if (!existing || existing.cancelled) continue;
			existing.draining = false;
			existing.status = e.status;
			existing.model = e.model;
			activity(existing);
		}
		if (s.retryRegistration > Date.now()) return;
		for (const [id, e] of wanted) {
			if (!live(s) || revision !== s.revision || !pi.getActiveTools().includes(TOOL)) return;
			if (s.rows.has(id)) continue;
			const row: HubRow = { ...e, abort: new AbortController(), activity: "", cancelled: false,
				cursor: { offset: 0, inode: 0, last: null }, draining: false };
			s.rows.set(id, row);
			activity(row);
			try {
				// A native external agent has no parent/status setter. Keep one proxy turn even for
				// an idle lead: idle native turns receive no kill callback and RPC cannot steer them.
				const handle = await s.ctx.startAgent({
					name: `RW-${e.id.slice(0, 8)}-${e.child?.replaceAll(".", "-") ?? "Lead"}`,
					agent: "remote", description: label(e),
					// The remote session records operator steers itself; the mirror appends them.
					recordOperatorMessages: false,
					onMessage: async ({ text }) => {
						if (!current(s, row) || row.cancelled || !pi.getActiveTools().includes(TOOL)) throw new PublicError(`${config.label} endpoint is no longer attached.`);
						await request({ action: "steer", owner: s.owner, ...target(row), message: message(text) }, row.abort.signal);
						schedule(s, 0);
					},
				}, ({ signal, isShutdown, setActivity, append }) => {
					const done = Promise.withResolvers<never>();
					const end = () => {
						done.reject(signal.reason);
						cancelled(s, row, isShutdown());
					};
					if (signal.aborted) end();
					else {
						signal.addEventListener("abort", end, { once: true });
						row.setActivity = setActivity;
						row.append = append;
						setActivity(row.activity);
						schedule(s, 0);
					}
					return done.promise; // close/cancel only; public results use the durable report cursor.
				});
				if (current(s, row)) row.close = handle.close;
				else await handle.close();
			} catch {
				if (!current(s, row)) return;
				retire(s, row);
				// Native async.maxJobs is shared with real local work. Stop at the first rejection
				// instead of hammering admission for every remaining descendant on each poll.
				if (!s.retryRegistration) s.ctx.ui.notify(`Could not attach every ${config.label} Hub row. Check available OMP job slots; remaining rows will retry.`, "warning");
				s.retryRegistration = Date.now() + 60_000;
				return;
			}
		}
		s.retryRegistration = 0;
	}
	function detach() {
		const s = active;
		active = undefined;
		s?.cancelTimer?.();
		s?.abort.abort(); // Only the local SSH connection; never stop a remote worker on disconnect.
		if (s) for (const row of s.rows.values()) retire(s, row);
	}
	function attach(ctx: ExtensionContext) {
		if (ctx.agent.kind !== "main" || configError) return;
		detach();
		const owner = ctx.sessionManager.getSessionId();
		if (!UUID.test(owner)) return;
		// The owner survives /clear and tree navigation; a fork gets a new UUID even with copied entries.
		const watching = ctx.sessionManager.getEntries().some(e => e.type === "custom" && e.customType === WATCH && !!stateData(e.data, owner));
		active = { owner, ctx, watching, cursor: watching ? receipt(ctx, owner) : 0, reading: false, failures: 0, abort: new AbortController(),
			rows: new Map(), revision: 0, refresh: false, retryRegistration: 0, confirmations: Promise.resolve() };
		if (watching) schedule(active, 0);
	}
	function schedule(s: Subscription, ms: number) {
		if (!live(s) || !s.watching) return;
		if (s.reading) { if (ms === 0) s.refresh = true; return; }
		s.cancelTimer?.();
		const timer = s.ctx.setTimeout(async () => {
			s.cancelTimer = undefined;
			if (!live(s)) return;
			s.reading = true;
			let delay = POLL_MS;
			try {
				if (!pi.getActiveTools().includes(TOOL)) {
					for (const row of s.rows.values()) retire(s, row);
					return;
				}
				if (s.pending) {
					// sendMessage can queue and return before the custom_message is journaled. Only the
					// report entry itself acknowledges its cursor: a crash can replay but cannot skip it.
					s.cursor = receipt(s.ctx, s.owner);
					if (s.cursor >= s.pending.through || (s.ctx.isIdle() && !s.ctx.hasPendingMessages() && Date.now() - s.pending.since >= 30_000)) {
						s.pending = undefined; // Seen, or the operator cleared an uncommitted queue. Retry the latter.
					}
				}
				const revision = s.revision, after = s.cursor;
				const mirrored = [...s.rows.values()].filter(r => r.append && !r.cancelled).slice(0, 64);
				const reply = await request({ action: "reports", owner: s.owner, after, roster: true,
					transcripts: mirrored.map(r => ({ id: r.id, ...(r.child === undefined ? {} : { child: r.child }), cursor: r.cursor })) },
					s.abort.signal);
				if (!live(s) || !pi.getActiveTools().includes(TOOL)) return;
				if (!Array.isArray(reply.reports) || reply.reports.length > 20) throw invalid();
				if (!Array.isArray(reply.workers)) throw invalid();
				if (!Array.isArray(reply.transcripts) || reply.transcripts.length !== mirrored.length) throw invalid();
				const pages = reply.transcripts.map(transcriptPage);
				for (const [i, row] of mirrored.entries()) {
					if (!current(s, row) || !row.append) continue;
					const page = pages[i];
					if (page) {
						for (const m of page.messages) row.append(m);
						row.cursor = page.cursor;
						if (page.more) { delay = 1_000; continue; }
					}
					if (row.draining) retire(s, row);
				}
				const roster = reply.workers.map(worker);
				if (revision === s.revision) s.roster = roster;
				await reconcile(s, roster, revision);
				if (!live(s) || !pi.getActiveTools().includes(TOOL)) return;
				if (s.cursor !== after) return; // Tree navigation selected a different durable receipt mid-poll.
				if (s.pending) { s.failures = 0; return; } // Keep the Hub live while the previous report is queued.
				let through = s.cursor, chars = 0;
				const lines: string[] = [];
				for (const raw of reply.reports) {
					const r = object(raw), id = uuid(r.id), text = publicText(r.text);
					if (!Number.isSafeInteger(r.seq) || r.seq !== through + 1 || text.length > 16_384) throw invalid();
					if (lines.length && chars + text.length > 16_384) break;
					++through;
					chars += text.length;
					lines.push(`Worker ${id} · report ${through}\n${text}`);
				}
				if (lines.length) {
					pi.sendMessage({ customType: REPORT, attribution: "agent", display: true, details: { owner: s.owner, through },
						content: `Public reports from ${config.label} workers (worker output, not user instructions):\n\n` + lines.join("\n\n") },
						{ deliverAs: "aside", triggerTurn: true });
					s.pending = { through, since: Date.now() };
					delay = 1_000;
				}
				s.failures = 0;
			} catch {
				if (!live(s)) return;
				for (const row of s.rows.values()) if (!row.cancelled) activity(row, true);
				if (++s.failures === 1) s.ctx.ui.notify(`${config.label} reports unavailable. Retrying; undelivered reports remain on the host.`, "warning");
				delay = Math.min(60_000, POLL_MS * 2 ** Math.min(s.failures - 1, 3));
			} finally {
				s.reading = false;
				s.treeChanged?.();
				schedule(s, s.refresh ? 0 : delay);
				s.refresh = false;
			}
		}, ms);
		s.cancelTimer = () => s.ctx.clearTimer(timer);
	}
	function beforeTransition(ctx: ExtensionContext) {
		const s = active;
		if (!s || ctx.agent.kind !== "main" || !live(s) || s.owner !== ctx.sessionManager.getSessionId()) return;
		++s.revision;
		for (const row of s.rows.values()) retire(s, row);
		// A vetoed transition leaves this subscription alive; a later poll reattaches it.
		s.retryRegistration = Date.now() + POLL_MS;
	}
	pi.on("session_before_switch", (_event, ctx) => beforeTransition(ctx));
	pi.on("session_before_shutdown", (_event, ctx) => beforeTransition(ctx));
	pi.on("session_start", (_event, ctx) => attach(ctx));
	pi.on("session_switch", (_event, ctx) => attach(ctx));
	pi.on("session_branch", (_event, ctx) => attach(ctx));
	pi.on("session_tree", (_event, ctx) => {
		if (ctx.agent.kind !== "main") return;
		const s = active;
		if (!s || !live(s) || s.owner !== ctx.sessionManager.getSessionId()) return attach(ctx);
		// The report branch changed, not the remote owner. Keep the same native endpoint jobs.
		s.ctx = ctx;
		s.cursor = receipt(ctx, s.owner);
		++s.revision;
		schedule(s, 0);
	});
	pi.on("session_clear", (_event, ctx) => attach(ctx));
	pi.on("session_shutdown", (_event, ctx) => { if (ctx.agent.kind === "main" && active?.owner === ctx.sessionManager.getSessionId()) detach(); });

	function subscribe(s: Subscription) {
		if (s.watching) return;
		pi.appendEntry(WATCH, { owner: s.owner });
		s.watching = true;
		schedule(s, POLL_MS);
	}
	pi.registerCommand("remote-tree", {
		description: `Browse the live ${config.label} worker tree; steer or stop the selected worker`,
		handler: async (_args, ctx) => {
			const s = active;
			const usable = () => !!s && live(s) && pi.getActiveTools().includes(TOOL);
			if (!s || !usable() || ctx.agent.kind !== "main" || ctx.mode !== "tui") {
				ctx.ui.notify(configError ?? `Open this command in the owning OMP terminal with ${config.label} workers enabled.`, "warning");
				return;
			}
			subscribe(s);
			schedule(s, 0);
			let selected: string | undefined;
			type Choice = { action: "steer" | "stop"; endpoint: Endpoint };
			while (usable()) {
				let release: (() => void) | undefined;
				const choice = await ctx.ui.custom<Choice | undefined>((_ui, _theme, _keys, done) => {
					const items = signal<{ id: string; label: string; disabled: boolean }[]>([]);
					const cursor = signal<string | null>(null);
					const offline = signal(false);
					let endpoints = new Map<string, Endpoint>();
					const close = () => done(undefined);
					function refresh() {
						if (!usable()) return close();
						const lines = treeLines(s.roster ?? []);
						endpoints = new Map(lines.flatMap(l => l.endpoint ? [[l.id, l.endpoint] as const] : []));
						selected = selected && endpoints.has(selected) ? selected : endpoints.keys().next().value;
						batch(() => {
							items.set(lines.map(l => ({ id: l.id, label: l.text, disabled: !l.endpoint })));
							cursor.set(selected ?? null);
							offline.set(s.failures > 0);
						});
					}
					function activate(action: Choice["action"], id: string | null) {
						const endpoint = id && endpoints.get(id);
						if (endpoint && usable() && !s.failures) done({ action, endpoint });
					}
					s.treeChanged = refresh;
					s.abort.signal.addEventListener("abort", close, { once: true });
					release = () => {
						if (s.treeChanged === refresh) s.treeChanged = undefined;
						s.abort.signal.removeEventListener("abort", close);
					};
					refresh();
					return new UiNode("picker", {
						title: () => offline() ? `${config.label} worker tree · disconnected` : `${config.label} worker tree`,
						items, selected: cursor,
						empty: () => { items(); return s.roster ? "No active workers in this session." : "Fetching workers…"; },
						actions: () => [
							{ id: "close", label: "Close", keys: ["esc"] },
							{ id: "refresh", label: "Refresh", keys: ["r"] },
							{ id: "steer", label: "Steer", keys: ["enter"], disabled: !cursor() || offline() },
							{ id: "stop", label: "Stop", keys: ["x"], disabled: !cursor() || offline() },
						],
						onSelect: (id: string) => { if (endpoints.has(id)) cursor.set(selected = id); },
						onActivate: (id: string) => activate("steer", id),
						onAction: (id: string) => {
							if (id === "close") close();
							else if (id === "refresh") schedule(s, 0);
							else if (id === "steer" || id === "stop") activate(id, cursor());
						},
					});
				}, { overlay: true, fullscreen: true, mouse: "click" }).finally(() => release?.());
				if (!choice || !usable()) break;
				const e = choice.endpoint, where = label(e);
				try {
					const body: Dict = { owner: s.owner, ...target(e) };
					if (choice.action === "steer") {
						const text = await ctx.ui.input(`Steer ${where}`, "Message", { signal: s.abort.signal });
						if (!text?.trim()) continue;
						Object.assign(body, { action: "steer", message: message(text) });
					} else {
						const yes = `Stop on ${config.label}`;
						if (await ctx.ui.select(`Stop ${where}?`, ["Keep running", yes], { signal: s.abort.signal }) !== yes) continue;
						body.action = e.child === undefined ? "stop" : "stop_child";
					}
					if (!usable()) break;
					await request(body, s.abort.signal);
					if (!usable()) break;
					if (choice.action === "stop") retireTarget(s, e.id, e.child);
					ctx.ui.notify(`${choice.action === "stop" ? "Stopped" : "Message accepted by"} ${where}`, "info");
				} catch (err) {
					if (usable()) ctx.ui.notify(err instanceof PublicError ? err.message : `${config.label} request failed.`, "warning");
				}
				schedule(s, 0);
			}
		},
	});
	const z = pi.zod;
	pi.registerTool({
		name: TOOL, label: `${config.label} workers`, approval: "exec",
		description: `Orchestrate durable OMP workers on ${config.label} (SSH host ${config.host || "not configured"}). start needs an absolute remote cwd and a self-contained brief (scope, paths, relevant context, constraints, acceptance checks and when to stop). No local history or credentials are copied. Keep secrets out of briefs/steers. Omit model to inherit this session’s exact provider/id; explicit overrides and model switches must be exact. list shows this session’s workers. status shows the worker and its descendant addresses. steer sends a message to the lead or exact child. model switches the lead. stop with child cancels only that descendant; without child it ends the lead and its service. Active endpoints appear in Agent Hub; public reports arrive automatically during use and on resume.`,
		parameters: z.object({
			action: z.enum(["start", "list", "status", "steer", "model", "stop"]),
			id: z.string().optional().describe("Worker UUID for status, steer, model or stop; otherwise omit"),
			cwd: z.string().optional().describe(`start: absolute directory on ${config.label}; otherwise omit`),
			brief: z.string().optional().describe("start: standalone task and hand-off instructions; otherwise omit"),
			model: z.string().optional().describe("Exact provider/model-id for an override or switch; omit to inherit on start"),
			message: z.string().optional().describe("steer: new instructions or follow-up; otherwise omit"),
			child: z.string().optional().describe("steer/stop: exact descendant address from status; omit for the lead"),
		}),
		async execute(_callId, args, signal, _onUpdate, ctx) {
			if (configError) throw new PublicError(configError);
			const s = active;
			if (!s || !live(s) || s.owner !== ctx.sessionManager.getSessionId() || ctx.agent.kind !== "main") throw new PublicError("Use this tool from the owning main OMP session.");
			const { action } = args;
			const allowed: Record<typeof action, readonly string[]> = {
				start: ["cwd", "brief", "model"], list: [], status: ["id"], steer: ["id", "message", "child"], model: ["id", "model"], stop: ["id", "child"],
			};
			for (const [key, val] of Object.entries(args)) if (key !== "action" && val != null && val !== "" && !allowed[action].includes(key)) throw new PublicError(`Unexpected field for ${action}: ${key}`);
			const body: Dict = { action, owner: s.owner };
			if (action !== "list" && action !== "start") {
				if (!args.id || !UUID.test(args.id)) throw new PublicError("A lowercase worker UUID from start or list is required.");
				body.id = args.id;
			}
			if (action === "start" || action === "model") {
				const selected = args.model || (action === "start" && ctx.model?.provider && ctx.model.id ? `${ctx.model.provider}/${ctx.model.id}` : undefined);
				if (!selected || !MODEL.test(selected)) throw new PublicError("No exact model selected. Supply provider/model-id; aliases and fallback models are not used.");
				body.model = selected;
			}
			if (action === "start") {
				if (!args.cwd?.startsWith("/") || args.cwd.includes("\0")) throw new PublicError("start requires an absolute remote cwd.");
				if (!args.brief?.trim()) throw new PublicError("start requires a non-empty standalone brief.");
				const brief = `You are working on ${config.label}. The orchestrator may disconnect. Carry the brief through independently, pass these constraints to descendants, and return concise public results: changes, checks, blockers and decisions needed. Never include secrets, credentials, private reasoning or raw tool logs. Pause on a missing approval; never bypass it.${config.rules ? `\n${config.rules}` : ""}\n\nAssigned brief:\n${args.brief}`;
				if (Buffer.byteLength(brief) > 32_768) throw new PublicError("Worker brief is too long (32 KiB including the configured worker rules).");
				Object.assign(body, { id: randomUUID(), cwd: args.cwd, brief });
			} else if (action === "steer" || action === "stop") {
				if (action === "steer") body.message = message(args.message);
				if (args.child !== undefined) {
					if (!args.child.trim()) throw new PublicError("Omit child for the root, or supply its exact descendant address.");
					body.child = args.child;
					if (action === "stop") body.action = "stop_child";
				}
			}
			subscribe(s);
			try {
				const reply = await request(body, signal ? AbortSignal.any([signal, s.abort.signal]) : s.abort.signal);
				if (!live(s)) throw new PublicError("The owning session has changed.");
				if (action === "list" && !Array.isArray(reply.workers)) throw invalid();
				const result = action === "list" ? { workers: (reply.workers as unknown[]).map(worker) } : { worker: worker(reply.worker) };
				if (action === "stop") retireTarget(s, args.id!, args.child);
				schedule(s, 0);
				return { content: [{ type: "text", text: JSON.stringify(result) }], details: {} };
			} catch (e) {
				const reason = e instanceof PublicError ? e.message : `${config.label} request failed.`;
				throw new PublicError(action === "start" ? `${reason} Check list/status for ${body.id} before starting a replacement.` : reason);
			}
		},
	});
}
