import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(process.argv[2] ?? "/private/tmp/custody-capital-aval");
const ppmDir = join(root, "ppm");
const pngDir = join(root, "frames");
mkdirSync(ppmDir, { recursive: true });
mkdirSync(pngDir, { recursive: true });

const width = 640;
const height = 400;
const framesPerState = 12;
const stages = [
	"asset-arrived",
	"title-verified",
	"trustee-authority",
	"custody-confirmed",
	"attestations-complete",
	"funding-gates-ready",
	"committee-locked",
	"default-delivery",
];

const palette = {
	paper: [244, 246, 248],
	sheet: [255, 255, 255],
	ink: [23, 32, 51],
	muted: [123, 135, 149],
	line: [210, 217, 225],
	blue: [49, 95, 134],
	blueSoft: [224, 235, 244],
	green: [53, 113, 84],
	greenSoft: [226, 240, 232],
	amber: [139, 101, 31],
	amberSoft: [244, 236, 217],
	red: [164, 73, 69],
	redSoft: [245, 232, 230],
};

function frameBuffer() {
	const data = Buffer.alloc(width * height * 3);
	for (let index = 0; index < width * height; index += 1) {
		data[index * 3] = palette.paper[0];
		data[index * 3 + 1] = palette.paper[1];
		data[index * 3 + 2] = palette.paper[2];
	}
	return data;
}

function blendPixel(data, x, y, color, alpha = 1) {
	if (x < 0 || y < 0 || x >= width || y >= height) return;
	const offset = (Math.floor(y) * width + Math.floor(x)) * 3;
	for (let channel = 0; channel < 3; channel += 1) {
		data[offset + channel] = Math.round(
			data[offset + channel] * (1 - alpha) + color[channel] * alpha,
		);
	}
}

function rect(data, x, y, w, h, color, alpha = 1) {
	for (
		let py = Math.max(0, Math.floor(y));
		py < Math.min(height, Math.ceil(y + h));
		py += 1
	) {
		for (
			let px = Math.max(0, Math.floor(x));
			px < Math.min(width, Math.ceil(x + w));
			px += 1
		) {
			blendPixel(data, px, py, color, alpha);
		}
	}
}

function roundedRect(data, x, y, w, h, radius, color, alpha = 1) {
	const r2 = radius * radius;
	for (let py = Math.floor(y); py < Math.ceil(y + h); py += 1) {
		for (let px = Math.floor(x); px < Math.ceil(x + w); px += 1) {
			const dx =
				px < x + radius
					? x + radius - px
					: px > x + w - radius
						? px - (x + w - radius)
						: 0;
			const dy =
				py < y + radius
					? y + radius - py
					: py > y + h - radius
						? py - (y + h - radius)
						: 0;
			if (dx === 0 || dy === 0 || dx * dx + dy * dy <= r2)
				blendPixel(data, px, py, color, alpha);
		}
	}
}

function circle(data, cx, cy, radius, color, alpha = 1) {
	const r2 = radius * radius;
	for (let y = Math.floor(cy - radius); y <= Math.ceil(cy + radius); y += 1) {
		for (let x = Math.floor(cx - radius); x <= Math.ceil(cx + radius); x += 1) {
			if ((x - cx) ** 2 + (y - cy) ** 2 <= r2)
				blendPixel(data, x, y, color, alpha);
		}
	}
}

function line(data, x1, y1, x2, y2, thickness, color, alpha = 1) {
	const distance = Math.max(1, Math.hypot(x2 - x1, y2 - y1));
	for (let step = 0; step <= distance; step += 1) {
		const progress = step / distance;
		circle(
			data,
			x1 + (x2 - x1) * progress,
			y1 + (y2 - y1) * progress,
			thickness / 2,
			color,
			alpha,
		);
	}
}

function ring(data, cx, cy, radius, thickness, color, alpha = 1) {
	circle(data, cx, cy, radius, color, alpha);
	circle(data, cx, cy, Math.max(0, radius - thickness), palette.sheet, 1);
}

function check(data, cx, cy, color) {
	line(data, cx - 11, cy, cx - 3, cy + 8, 5, color);
	line(data, cx - 3, cy + 8, cx + 14, cy - 10, 5, color);
}

function lock(data, cx, cy, color, background) {
	ring(data, cx, cy - 13, 17, 6, color);
	rect(data, cx - 24, cy - 12, 48, 38, background);
	roundedRect(data, cx - 24, cy - 12, 48, 38, 8, color);
	circle(data, cx, cy + 4, 4, background);
	rect(data, cx - 2, cy + 6, 4, 10, background);
}

function drawRail(data, active) {
	const startX = 94;
	const endX = 546;
	const y = 338;
	line(data, startX, y, endX, y, 3, palette.line);
	for (let index = 0; index < stages.length; index += 1) {
		const x = startX + ((endX - startX) * index) / (stages.length - 1);
		const completed = index <= active;
		const color =
			index === 7 && active === 7
				? palette.red
				: completed
					? palette.green
					: palette.line;
		circle(data, x, y, index === active ? 9 : 6, palette.sheet);
		circle(data, x, y, index === active ? 6 : 4, color);
	}
}

function drawBase(data, pulse) {
	roundedRect(data, 48, 42, 544, 258, 26, palette.sheet);
	roundedRect(data, 49, 43, 542, 256, 25, palette.line, 0.18);
	roundedRect(data, 54, 48, 532, 246, 22, palette.sheet);
	for (let radius = 72; radius >= 54; radius -= 6) {
		circle(data, 320, 168, radius + pulse * 2, palette.blue, 0.018);
	}
	roundedRect(data, 250, 108, 140, 120, 24, palette.blueSoft);
	roundedRect(data, 258, 116, 124, 104, 20, palette.sheet);
	ring(data, 320, 168, 31, 8, palette.blue, 0.92);
	circle(data, 320, 168, 12 + pulse, palette.blue, 0.9);
}

function drawStage(data, stage, phase) {
	const pulse = (Math.sin(phase * Math.PI * 2) + 1) / 2;
	drawBase(data, pulse);
	if (stage === 0) {
		const offset = Math.round(pulse * 8);
		roundedRect(data, 90 + offset, 132, 84, 72, 14, palette.blueSoft);
		roundedRect(data, 102 + offset, 144, 60, 48, 10, palette.blue);
		line(data, 180, 168, 238, 168, 5, palette.blue, 0.65);
		circle(data, 226, 168, 7, palette.blue);
	}
	if (stage === 1) {
		roundedRect(data, 92, 118, 88, 108, 12, palette.blueSoft);
		roundedRect(data, 105, 130, 62, 82, 8, palette.sheet);
		line(data, 116, 150, 155, 150, 3, palette.line);
		line(data, 116, 164, 148, 164, 3, palette.line);
		circle(data, 184, 196, 25 + pulse * 2, palette.greenSoft);
		circle(data, 184, 196, 18, palette.green);
		check(data, 184, 196, palette.sheet);
	}
	if (stage === 2) {
		const points = [
			[118, 150],
			[118, 210],
			[200, 180],
		];
		for (const [x, y] of points)
			line(data, x, y, 242, 168, 4, palette.blue, 0.38);
		for (const [x, y] of points) {
			circle(data, x, y, 18 + pulse, palette.blueSoft);
			circle(data, x, y, 8, palette.blue);
		}
	}
	if (stage === 3) {
		roundedRect(data, 428, 108, 112, 120, 18, palette.blueSoft);
		roundedRect(data, 440, 120, 88, 96, 14, palette.blue);
		ring(data, 484, 168, 27, 6, palette.sheet);
		line(data, 484, 141, 484, 195, 4, palette.sheet);
		line(data, 457, 168, 511, 168, 4, palette.sheet);
		circle(data, 484, 168, 7 + pulse, palette.sheet);
	}
	if (stage === 4) {
		for (const [x, y] of [
			[456, 132],
			[510, 168],
			[456, 204],
		]) {
			circle(data, x, y, 22 + pulse, palette.greenSoft);
			circle(data, x, y, 15, palette.green);
			check(data, x, y, palette.sheet);
		}
		line(data, 398, 168, 430, 168, 4, palette.green, 0.5);
	}
	if (stage === 5) {
		for (let index = 0; index < 6; index += 1) {
			const x = 420 + (index % 3) * 52;
			const y = 132 + Math.floor(index / 3) * 72;
			roundedRect(data, x, y, 38, 38, 10, palette.greenSoft);
			circle(data, x + 19, y + 19, 8 + pulse, palette.green);
		}
	}
	if (stage === 6) {
		circle(data, 484, 168, 58 + pulse * 2, palette.amberSoft);
		lock(data, 484, 168, palette.amber, palette.amberSoft);
		line(data, 398, 168, 424, 168, 4, palette.amber, 0.45);
	}
	if (stage === 7) {
		line(data, 390, 168, 462 + pulse * 10, 168, 7, palette.red, 0.7);
		circle(data, 454 + pulse * 10, 168, 9, palette.red);
		roundedRect(data, 480, 128, 78, 80, 12, palette.redSoft);
		roundedRect(data, 492, 140, 54, 56, 8, palette.red);
		line(data, 492, 158, 546, 158, 3, palette.redSoft);
		line(data, 519, 140, 519, 196, 3, palette.redSoft);
	}
	drawRail(data, stage);
}

let frameNumber = 0;
for (let stage = 0; stage < stages.length; stage += 1) {
	for (let frame = 0; frame < framesPerState; frame += 1) {
		const data = frameBuffer();
		drawStage(data, stage, frame / framesPerState);
		const header = Buffer.from(`P6\n${width} ${height}\n255\n`, "ascii");
		writeFileSync(
			join(ppmDir, `frame-${String(frameNumber).padStart(4, "0")}.ppm`),
			Buffer.concat([header, data]),
		);
		frameNumber += 1;
	}
}

const ffmpeg = spawnSync(
	"ffmpeg",
	[
		"-hide_banner",
		"-loglevel",
		"error",
		"-y",
		"-framerate",
		"30",
		"-i",
		join(ppmDir, "frame-%04d.ppm"),
		"-start_number",
		"0",
		join(pngDir, "frame-%04d.png"),
	],
	{ encoding: "utf8" },
);
if (ffmpeg.status !== 0)
	throw new Error(ffmpeg.stderr || "FFmpeg frame conversion failed");

const units = stages.map((state, index) => ({
	id: `${state}.body`,
	kind: "body",
	source: "custody-capital-frames",
	range: [index * framesPerState, (index + 1) * framesPerState],
	playback: "loop",
	ports: [{ id: "default", entryFrame: 0, portalFrames: [0, 6] }],
}));
const states = stages.map((state) => ({
	id: state,
	bodyUnit: `${state}.body`,
}));
const edges = [];
for (let index = 0; index < stages.length - 1; index += 1) {
	for (const [from, to] of [
		[stages[index], stages[index + 1]],
		[stages[index + 1], stages[index]],
	]) {
		edges.push({
			id: `${from}.${to}`,
			from,
			to,
			start: { type: "cut", targetPort: "default", maxWaitFrames: 1 },
			continuity: "cut",
			targetRunwayFrames: 6,
		});
	}
}

const project = {
	projectVersion: "0.3",
	profile: "avc-annexb-opaque-v1",
	canvas: {
		width,
		height,
		fit: "contain",
		pixelAspect: [1, 1],
		colorSpace: "srgb",
	},
	frameRate: { numerator: 30, denominator: 1 },
	renditions: [
		{
			id: "avc.1x",
			width,
			height,
			encoding: {
				codec: "h264",
				preset: "slow",
				rateControl: { mode: "crf", crf: 18, maxBitrate: 4_000_000 },
			},
		},
	],
	sources: [
		{
			id: "custody-capital-frames",
			type: "png-sequence",
			directory: "frames",
			prefix: "frame-",
			digits: 4,
			suffix: ".png",
			firstNumber: 0,
			frameCount: stages.length * framesPerState,
		},
	],
	units,
	initialState: stages[0],
	states,
	edges,
	bindings: [],
};
writeFileSync(
	join(root, "motion.json"),
	`${JSON.stringify(project, null, 2)}\n`,
);
console.log(JSON.stringify({ root, frames: frameNumber, states }, null, 2));
