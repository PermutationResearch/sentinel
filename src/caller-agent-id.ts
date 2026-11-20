/** Stable 32-bit FNV-1a hash of a caller identifier (see reputation design). */
export function callerToAgentId(identifier: string): number {
	let h = 0x811c9dc5;
	for (let i = 0; i < identifier.length; i++) {
		h ^= identifier.charCodeAt(i);
		h = Math.imul(h, 0x01000193) >>> 0;
	}
	return h;
}
