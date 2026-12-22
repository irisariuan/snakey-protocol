// Krait's meeting point for Cloudflare Workers. It speaks the protocol
// described in ../meet.go, and ../meet_test.go runs against both.
//
// One Durable Object per room holds the server's WebSocket. It sleeps
// (hibernates) between devices, so waiting costs nothing.
import { DurableObject } from "cloudflare:workers";

const MAX_MESSAGE = 8 << 10;
const ID_SIZE = 8;
const ANSWER_WITHIN = 10_000; // ms
const MAX_WAITING = 32;

const text = (status, body) => new Response(body + "\n", { status });

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

// ownsRoom reports whether the request shows the secret of the room: the
// room's name is the SHA-256 of it.
async function ownsRoom(request, room) {
	const token = (request.headers.get("Authorization") ?? "").match(/^Bearer ([\w-]{43})$/)?.[1];
	if (!token) return false;
	const raw = Uint8Array.from(atob(token.replaceAll("-", "+").replaceAll("_", "/") + "="), (c) => c.charCodeAt(0));
	const name = new TextEncoder().encode(hex(await crypto.subtle.digest("SHA-256", raw)));
	return crypto.subtle.timingSafeEqual(name, new TextEncoder().encode(room));
}

export default {
	async fetch(request, env) {
		const room = new URL(request.url).pathname.match(/\/v1\/([0-9a-f]{64})$/)?.[1];
		// ROOMS lists the rooms that may be used, separated by commas or
		// spaces. Empty: anyone who finds this address can use it for
		// rooms of their own. A request for a room that is not listed
		// ends here, but runs this Worker and counts as one all the same.
		const only = (env.ROOMS ?? "").split(/[\s,]+/).filter(Boolean);
		if (!room || (only.length > 0 && !only.includes(room))) return text(404, "not found");
		if (request.method === "GET") {
			if (!(await ownsRoom(request, room))) return text(401, "not your room");
			if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") return text(426, "a WebSocket only");
		} else if (request.method !== "POST") {
			return text(405, "method not allowed");
		}
		return env.ROOM.get(env.ROOM.idFromName(room)).fetch(request);
	},
};

export class Room extends DurableObject {
	// Exchange ID in hex -> function that takes the answer, or null if the
	// server that was asked is gone.
	waiting = new Map();

	async fetch(request) {
		return request.method === "GET" ? this.host() : this.guest(request);
	}

	// host lets the server in. Only the newest connection counts: an older
	// one is the same server from before it lost its connection.
	host() {
		for (const ws of this.ctx.getWebSockets()) ws.close(1008, "replaced");
		this.gone();
		const [theirs, ours] = Object.values(new WebSocketPair());
		this.ctx.acceptWebSocket(ours);
		ours.serializeAttachment(Date.now());
		return new Response(null, { status: 101, webSocket: theirs });
	}

	// gone tells the waiting devices that no answer will come.
	gone() {
		for (const resolve of this.waiting.values()) resolve(null);
	}

	// current is the server's connection, if there is one.
	current() {
		return this.ctx
			.getWebSockets()
			.filter((ws) => ws.readyState === WebSocket.OPEN)
			.sort((a, b) => b.deserializeAttachment() - a.deserializeAttachment())[0];
	}

	async guest(request) {
		if (!this.current()) return text(404, "nobody here");
		if (Number(request.headers.get("Content-Length")) > MAX_MESSAGE) return text(413, "too long");
		const body = await readUpTo(request.body, MAX_MESSAGE);
		if (!body) return text(413, "too long");
		if (this.waiting.size >= MAX_WAITING) return text(429, "busy");
		const ws = this.current();
		if (!ws) return text(404, "nobody here");

		const message = new Uint8Array(ID_SIZE + body.length);
		crypto.getRandomValues(message.subarray(0, ID_SIZE));
		message.set(body, ID_SIZE);
		const id = hex(message.subarray(0, ID_SIZE));
		let timer;
		const answer = await new Promise((resolve) => {
			this.waiting.set(id, resolve);
			timer = setTimeout(resolve, ANSWER_WITHIN);
			try {
				ws.send(message);
			} catch {
				resolve(null);
			}
		});
		clearTimeout(timer); // a running timer would keep the object awake
		this.waiting.delete(id);
		if (!answer) return text(answer === null ? 404 : 504, "no answer");
		if (answer.byteLength === 0) return text(403, "the server says no");
		return new Response(answer, {
			headers: { "Content-Type": "application/octet-stream", "Cache-Control": "no-store" },
		});
	}

	webSocketMessage(ws, message) {
		if (typeof message === "string" || message.byteLength < ID_SIZE || message.byteLength > ID_SIZE + MAX_MESSAGE) {
			ws.close(1003);
			return;
		}
		this.waiting.get(hex(message.slice(0, ID_SIZE)))?.(message.slice(ID_SIZE));
	}

	webSocketClose(ws) {
		try {
			ws.close();
		} catch {
			// Closed already.
		}
		if (!this.current()) this.gone();
	}

	webSocketError(ws) {
		this.webSocketClose(ws);
	}
}

// readUpTo reads a body of at most max bytes; null if it is longer.
async function readUpTo(body, max) {
	const parts = [];
	let size = 0;
	for await (const part of body ?? []) {
		size += part.length;
		if (size > max) return null;
		parts.push(part);
	}
	const out = new Uint8Array(size);
	let at = 0;
	for (const part of parts) {
		out.set(part, at);
		at += part.length;
	}
	return out;
}
