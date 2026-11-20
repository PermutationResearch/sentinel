type CustodyStage = {
	id: string;
	label: string;
	kicker: string;
	description: string;
	evidence: string[];
	status: "recorded" | "verified" | "ready" | "locked" | "recovery";
};

type AvalPlayerLike = HTMLElement & {
	readiness?: string;
	visualState?: string;
	send?: (event: string) => boolean;
};

const stages: CustodyStage[] = [
	{
		id: "asset-arrived",
		label: "Asset arrives",
		kicker: "Intake recorded",
		description:
			"The asset receives a passport ID and enters controlled intake. No value, title, or custody claim is trusted yet.",
		evidence: ["Passport ID", "Intake receipt", "Owner declaration"],
		status: "recorded",
	},
	{
		id: "title-verified",
		label: "Title verified",
		kicker: "Ownership evidence",
		description:
			"Title, provenance, lien, and stolen-property checks are bound to the asset passport as signed evidence.",
		evidence: ["Title search", "Provenance chain", "Lien and theft checks"],
		status: "verified",
	},
	{
		id: "trustee-authority",
		label: "Trustee authority",
		kicker: "Legal control",
		description:
			"The trustee and bankruptcy-remote SPV authority are established before any lender capital can be committed.",
		evidence: [
			"SPV assignment",
			"Trustee acknowledgement",
			"Jurisdiction opinion",
		],
		status: "verified",
	},
	{
		id: "custody-confirmed",
		label: "Custody confirmed",
		kicker: "Possession controlled",
		description:
			"The custodian independently confirms possession, vault location, condition, and the withdrawal-control hierarchy.",
		evidence: ["Vault receipt", "Condition report", "Custodian signature"],
		status: "verified",
	},
	{
		id: "attestations-complete",
		label: "Attestations arrive",
		kicker: "Value protected",
		description:
			"Approved appraisal and insurance attestations establish the policy value and protection required for underwriting.",
		evidence: [
			"Independent appraisal",
			"Insurance binder",
			"Provider authority",
		],
		status: "verified",
	},
	{
		id: "funding-gates-ready",
		label: "Funding gates ready",
		kicker: "Evidence complete",
		description:
			"Custody, legal, compliance, valuation, entitlement, and agent-security gates agree. This creates eligibility—not funding authority.",
		evidence: ["Six hard gates", "Policy LTV", "Security sign-off"],
		status: "ready",
	},
	{
		id: "committee-locked",
		label: "Committee lock",
		kicker: "Capital still disabled",
		description:
			"The facility remains locked until authenticated, segregated committee roles approve the exact offer and exposure.",
		evidence: [
			"Approved offer",
			"Segregated votes",
			"Funding transaction scope",
		],
		status: "locked",
	},
	{
		id: "default-delivery",
		label: "Default delivery",
		kicker: "Recovery demonstrated",
		description:
			"A default path transfers the entitlement to the lender and instructs delivery or liquidation of an asset already in custody.",
		evidence: [
			"Default authorization",
			"Entitlement transfer",
			"Delivery or liquidation receipt",
		],
		status: "recovery",
	},
];

const byId = new Map(
	stages.map((stage, index) => [stage.id, { stage, index }]),
);

export function startCustodyCapitalDemo(): void {
	const root = document.querySelector<HTMLElement>(
		"[data-custody-capital-demo]",
	);
	if (!root) return;
	const demoRoot = root;

	const player = root.querySelector<AvalPlayerLike>("#cc-aval-motion");
	const motionTarget = root.querySelector<HTMLButtonElement>("#cc-aval-target");
	const runtime = root.querySelector<HTMLElement>("[data-motion-runtime]");
	const motionStatus = root.querySelector<HTMLElement>("[data-motion-status]");
	const title = root.querySelector<HTMLElement>("[data-stage-title]");
	const kicker = root.querySelector<HTMLElement>("[data-stage-kicker]");
	const description = root.querySelector<HTMLElement>(
		"[data-stage-description]",
	);
	const evidence = root.querySelector<HTMLElement>("[data-stage-evidence]");
	const counter = root.querySelector<HTMLElement>("[data-stage-counter]");
	const playButton = root.querySelector<HTMLButtonElement>("[data-play-story]");
	const resetButton =
		root.querySelector<HTMLButtonElement>("[data-reset-story]");
	const controls = Array.from(
		root.querySelectorAll<HTMLButtonElement>("[data-stage]"),
	);

	let currentIndex = 0;
	let playGeneration = 0;

	function renderRuntime(
		message: string,
		status: "loading" | "ready" | "fallback" | "error",
	): void {
		if (motionStatus) motionStatus.textContent = message;
		if (runtime) runtime.dataset.status = status;
	}

	function reflectMotionState(state: string | undefined): void {
		const engaged = state === "inspected";
		motionTarget?.setAttribute("aria-pressed", String(engaged));
		renderRuntime(
			state === "inspected" ? "Artwork inspected" : "Artwork in custody",
			"ready",
		);
	}

	function updateReadiness(): void {
		if (!player?.send) {
			renderRuntime("Static artwork fallback", "fallback");
			return;
		}
		if (player.readiness === "interactiveReady") {
			reflectMotionState(player.visualState);
			return;
		}
		if (player.readiness === "staticReady") {
			renderRuntime("Static AVAL state", "fallback");
			return;
		}
		renderRuntime(`Preparing · ${player.readiness ?? "runtime"}`, "loading");
	}

	function stopStory(): void {
		playGeneration += 1;
		if (playButton) {
			playButton.dataset.playing = "false";
			playButton.textContent = "Play custody walkthrough";
		}
	}

	function selectStage(
		id: string,
		options: { keepPlaying?: boolean } = {},
	): void {
		const selected = byId.get(id);
		if (!selected) return;
		currentIndex = selected.index;
		demoRoot.dataset.state = selected.stage.id;
		demoRoot.dataset.status = selected.stage.status;
		if (title) title.textContent = selected.stage.label;
		if (kicker) kicker.textContent = selected.stage.kicker;
		if (description) description.textContent = selected.stage.description;
		if (counter)
			counter.textContent = `${selected.index + 1} of ${stages.length}`;
		if (evidence) {
			evidence.replaceChildren(
				...selected.stage.evidence.map((item) => {
					const node = document.createElement("li");
					node.textContent = item;
					return node;
				}),
			);
		}
		for (const control of controls) {
			const controlId = control.dataset.stage;
			const controlStage = controlId ? byId.get(controlId) : undefined;
			control.setAttribute("aria-selected", String(controlId === id));
			control.dataset.complete = String(
				(controlStage?.index ?? 99) <= selected.index,
			);
		}
		if (!options.keepPlaying) stopStory();
	}

	for (const control of controls) {
		control.addEventListener("click", () => {
			const id = control.dataset.stage;
			if (id) selectStage(id);
		});
	}

	playButton?.addEventListener("click", async () => {
		if (playButton.dataset.playing === "true") {
			stopStory();
			return;
		}
		const generation = ++playGeneration;
		playButton.dataset.playing = "true";
		playButton.textContent = "Pause walkthrough";
		for (let index = currentIndex; index < stages.length; index += 1) {
			if (generation !== playGeneration) return;
			selectStage(stages[index].id, { keepPlaying: true });
			await new Promise((resolve) => window.setTimeout(resolve, 1450));
		}
		if (generation === playGeneration) stopStory();
	});

	resetButton?.addEventListener("click", () => selectStage(stages[0].id));
	motionTarget?.addEventListener("click", () => {
		if (!player?.send) return;
		const engaged = motionTarget.getAttribute("aria-pressed") === "true";
		player.send(engaged ? "inspect.leave" : "inspect.enter");
	});
	player?.addEventListener("readinesschange", updateReadiness);
	player?.addEventListener("visualstatechange", (event) => {
		const detail = (event as CustomEvent<{ to?: string }>).detail;
		reflectMotionState(detail?.to ?? player.visualState);
	});
	player?.addEventListener("fallback", () => {
		renderRuntime("Static artwork fallback", "fallback");
	});
	player?.addEventListener("error", () => {
		renderRuntime("AVAL fallback retained", "error");
	});

	selectStage(stages[0].id);
	updateReadiness();
}
