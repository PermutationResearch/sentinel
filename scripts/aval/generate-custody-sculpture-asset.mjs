import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const input = resolve(process.argv[2] ?? "/private/tmp/custody-sculpture.mp4");
const outputDirectory = resolve(
	process.argv[3] ?? "/private/tmp/custody-sculpture-aval",
);
const width = 1280;
const height = 720;
const frameRate = 24;
const framesPerState = 192;

mkdirSync(outputDirectory, { recursive: true });
const authoredVideo = join(outputDirectory, "custody-sculpture-authored.mp4");

const filter = [
	`[0:v]scale=${width}:${height}:force_original_aspect_ratio=decrease,pad=${width}:${height}:(ow-iw)/2:(oh-ih)/2:color=black,fps=${frameRate},setsar=1,split=2[idle][verified]`,
	"[idle]split=2[idle-forward][idle-reverse-source]",
	"[idle-reverse-source]reverse[idle-reverse]",
	"[idle-forward][idle-reverse]concat=n=2:v=1:a=0[idle-loop]",
	"[verified]eq=saturation=1.32:contrast=1.05:brightness=0.015,unsharp=5:5:0.35:3:3:0.15,split=2[verified-forward][verified-reverse-source]",
	"[verified-reverse-source]reverse[verified-reverse]",
	"[verified-forward][verified-reverse]concat=n=2:v=1:a=0[verified-loop]",
	"[idle-loop][verified-loop]concat=n=2:v=1:a=0[out]",
].join(";");

const ffmpeg = spawnSync(
	"ffmpeg",
	[
		"-y",
		"-i",
		input,
		"-filter_complex",
		filter,
		"-map",
		"[out]",
		"-an",
		"-c:v",
		"libx264",
		"-preset",
		"slow",
		"-crf",
		"18",
		"-pix_fmt",
		"yuv420p",
		"-movflags",
		"+faststart",
		authoredVideo,
	],
	{ encoding: "utf8" },
);

if (ffmpeg.status !== 0) {
	throw new Error(ffmpeg.stderr || "FFmpeg authoring failed");
}

const project = {
	projectVersion: "0.3",
	profile: "avc-annexb-opaque-v1",
	canvas: {
		width,
		height,
		fit: "cover",
		pixelAspect: [1, 1],
		colorSpace: "srgb",
	},
	frameRate: { numerator: frameRate, denominator: 1 },
	renditions: [
		{
			id: "avc.1x",
			width,
			height,
			encoding: {
				codec: "h264",
				preset: "slow",
				rateControl: {
					mode: "crf",
					crf: 20,
					maxBitrate: 6_000_000,
				},
			},
		},
	],
	sources: [
		{
			id: "custody-sculpture",
			type: "video",
			path: "custody-sculpture-authored.mp4",
			timing: { mode: "exact" },
		},
	],
	units: [
		{
			id: "idle.body",
			kind: "body",
			source: "custody-sculpture",
			range: [0, framesPerState],
			playback: "loop",
			ports: [
				{
					id: "default",
					entryFrame: 0,
					portalFrames: [0, framesPerState - 1],
				},
			],
		},
		{
			id: "inspected.body",
			kind: "body",
			source: "custody-sculpture",
			range: [framesPerState, framesPerState * 2],
			playback: "loop",
			ports: [
				{
					id: "default",
					entryFrame: 0,
					portalFrames: [0, framesPerState - 1],
				},
			],
		},
	],
	initialState: "idle",
	states: [
		{ id: "idle", bodyUnit: "idle.body" },
		{ id: "inspected", bodyUnit: "inspected.body" },
	],
	edges: [
		{
			id: "idle.inspected",
			from: "idle",
			to: "inspected",
			trigger: { type: "event", name: "inspect.enter" },
			start: { type: "cut", targetPort: "default", maxWaitFrames: 1 },
			continuity: "cut",
			targetRunwayFrames: 12,
		},
		{
			id: "inspected.idle",
			from: "inspected",
			to: "idle",
			trigger: { type: "event", name: "inspect.leave" },
			start: { type: "cut", targetPort: "default", maxWaitFrames: 1 },
			continuity: "cut",
			targetRunwayFrames: 12,
		},
	],
	bindings: [
		{ source: "engagement.on", event: "inspect.enter" },
		{ source: "engagement.off", event: "inspect.leave" },
	],
};

writeFileSync(
	join(outputDirectory, "motion.json"),
	`${JSON.stringify(project, null, 2)}\n`,
);

console.log(
	JSON.stringify(
		{
			authoredVideo,
			outputDirectory,
			states: project.states.map((state) => state.id),
		},
		null,
		2,
	),
);
