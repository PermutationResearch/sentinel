import assert from "node:assert/strict";
import test from "node:test";

import { RegexPiiDetector } from "../packages/veilstream-browser/src/index.js";

const detector = new RegexPiiDetector();

function found(text: string): string[] {
	return detector
		.detect(text)
		.map((span) => `${span.label}:${text.slice(span.start, span.end)}`);
}

function assertFinds(text: string, expected: string[]) {
	const spans = found(text);
	for (const item of expected) {
		assert.ok(
			spans.includes(item),
			`expected ${item} in ${JSON.stringify(text)}, got ${JSON.stringify(spans)}`,
		);
	}
}

function assertNoLabel(text: string, label: string) {
	const spans = found(text).filter((span) => span.startsWith(`${label}:`));
	assert.deepEqual(
		spans,
		[],
		`no ${label} expected in ${JSON.stringify(text)}`,
	);
}

test("structured-pii: values announced by a cue word", () => {
	assertFinds("The account number for this loan is Z95632187.", [
		"ACCOUNT_NUMBER:Z95632187",
	]);
	assertFinds("account_number: 9837256132", ["ACCOUNT_NUMBER:9837256132"]);
	assertFinds("| Account Number      | 476298513019 |", [
		"ACCOUNT_NUMBER:476298513019",
	]);
	assertFinds("Social Security Numbers: 340-61-8071, 527 683 015", [
		"SSN:340-61-8071",
		"SSN:527 683 015",
	]);
	assertFinds("SSN of affected individual: 254 776 834.", ["SSN:254 776 834"]);
	assertFinds("Contact: 3696286237, 00466223582, Address: 4 Elm Road", [
		"PHONE:3696286237",
		"PHONE:00466223582",
	]);
	assertFinds("contact our support team at 06 12 34 56 78 or by email", [
		"PHONE:06 12 34 56 78",
	]);
});

test("structured-pii: cue words do not turn amounts, dates or short numbers into identifiers", () => {
	assertNoLabel("Your account balance is 12345.67 today.", "ACCOUNT_NUMBER");
	assertNoLabel("The account was opened on 2023-05-01.", "ACCOUNT_NUMBER");
	assertNoLabel("Please call 911 now.", "PHONE");
	assertNoLabel("This accounts for 2024000 of revenue.", "ACCOUNT_NUMBER");
});

test("structured-pii: phone shapes without a cue", () => {
	assertFinds("Ring +44(0)151 4960594 or +91-98765-43210.", [
		"PHONE:+44(0)151 4960594",
		"PHONE:+91-98765-43210",
	]);
	assertFinds("Office line 01273 335214, mobile (07)-1515-8741.", [
		"PHONE:01273 335214",
		"PHONE:(07)-1515-8741",
	]);
	assertFinds("(781)614-0869x605 or 001-432-359-4793x185", [
		"PHONE:(781)614-0869x605",
		"PHONE:001-432-359-4793x185",
	]);
	assertNoLabel("Released 01.02.2023, build 0755.", "PHONE");
});

test("structured-pii: national identifiers", () => {
	assertFinds("NI number QQ 12 34 56 C and AB123456C.", [
		"SSN:QQ 12 34 56 C",
		"SSN:AB123456C",
	]);
	// Equal spans: the SSN shape wins over the national phone shape.
	assertFinds("Anis, with the ssn of 058-63-2470, hereby agrees.", [
		"SSN:058-63-2470",
	]);
});

test("structured-pii: IPv6 addresses, not times, C++ scopes or MAC addresses", () => {
	assertFinds(
		"Peers 2001:0db8:85a3:0000:0000:8a2e:0370:7334 and 2a02:4d60:1031::85e1:79f2.",
		[
			"IP_ADDRESS:2001:0db8:85a3:0000:0000:8a2e:0370:7334",
			"IP_ADDRESS:2a02:4d60:1031::85e1:79f2",
		],
	);
	assertNoLabel("Meet at 12:30:45 and call std::vector::size.", "IP_ADDRESS");
	assertNoLabel("MAC 00:1A:2B:3C:4D:5E", "IP_ADDRESS");
});

test("structured-pii: IBANs are upper case; key names and tokens are not account numbers", () => {
	assertFinds("Pay NL67 ABNA 1234 5678 90 or GB29NWBK60161331926819.", [
		"ACCOUNT_NUMBER:NL67 ABNA 1234 5678 90",
		"ACCOUNT_NUMBER:GB29NWBK60161331926819",
	]);
	assertNoLabel(
		"Sign with Ed25519; token Nz66EMg5IRPWIsWGT8bX9; ASN AS16509.",
		"ACCOUNT_NUMBER",
	);
});

test("structured-pii: street addresses in common formats", () => {
	assertFinds("Ship to 342 Renee Passage, 34199, Savannahfurt, TN today.", [
		"ADDRESS:342 Renee Passage, 34199, Savannahfurt, TN",
	]);
	assertFinds("She lives at 598 Old Morgantown Rd W.", [
		"ADDRESS:598 Old Morgantown Rd W",
	]);
	assertFinds("Insured: Flat 90 86 Norris River", [
		"ADDRESS:Flat 90 86 Norris River",
	]);
	assertFinds("Inspection at King Fahd Road, Bldg 27.", [
		"ADDRESS:King Fahd Road, Bldg 27",
	]);
	assertFinds("Address: H.No. 32 Kuruvilla Nagar, Bhimavaram, Telangana", [
		"ADDRESS:H.No. 32 Kuruvilla Nagar, Bhimavaram, Telangana",
	]);
	assertFinds("Paris office: 22, Boulevard Haussmann", [
		"ADDRESS:22, Boulevard Haussmann",
	]);
	assertFinds("Ulitsa Tverskaya, 15 and Rua da República 45", [
		"ADDRESS:Ulitsa Tverskaya, 15",
		"ADDRESS:Rua da República 45",
	]);
	assertFinds("Postal: 2 Quinn trail, Apt. 8", [
		"ADDRESS:2 Quinn trail, Apt. 8",
	]);
	assertFinds("Deliver to Dillon Pathway, North Cindychester.", [
		"ADDRESS:Dillon Pathway, North Cindychester",
	]);
});

test("structured-pii: whole addresses with postcode, town and country", () => {
	assertFinds("410 Ross fall, HX1 4UJ, Sharonville", [
		"ADDRESS:410 Ross fall, HX1 4UJ, Sharonville",
	]);
	assertFinds("Send it to 123 Main Street, New York, NY 10001, USA.", [
		"ADDRESS:123 Main Street, New York, NY 10001, USA",
	]);
	assertFinds("Siège : 51 Rue du Four, 75006 Paris, France.", [
		"ADDRESS:51 Rue du Four, 75006 Paris, France",
	]);
	assertFinds("34, Rue de la Paix\n75001 Paris", [
		"ADDRESS:34, Rue de la Paix\n75001 Paris",
	]);
	assertFinds("34 Boulevard des Filles du Calvaire, 75011 Paris", [
		"ADDRESS:34 Boulevard des Filles du Calvaire, 75011 Paris",
	]);
	assertFinds("Résidence : 6 chemin de Laine, Apt. 267", [
		"ADDRESS:6 chemin de Laine, Apt. 267",
	]);
});

test("structured-pii: European street formats", () => {
	assertFinds(
		"Drottninggatan 16, 111 51 Stockholm; 2 Fabriksgatan, Östersund",
		[
			"ADDRESS:Drottninggatan 16, 111 51 Stockholm",
			"ADDRESS:2 Fabriksgatan, Östersund",
		],
	);
	assertFinds("Nytorget 33 and Parkstigen 18", [
		"ADDRESS:Nytorget 33",
		"ADDRESS:Parkstigen 18",
	]);
	assertFinds("Linkestr. 92, Theodor-Heuss-Ring 1, Nurten-Jacob-Platz 1/4", [
		"ADDRESS:Linkestr. 92",
		"ADDRESS:Theodor-Heuss-Ring 1",
		"ADDRESS:Nurten-Jacob-Platz 1/4",
	]);
	assertFinds("0 Joeydreef, 8142 BS, Winterswijk", [
		"ADDRESS:0 Joeydreef, 8142 BS, Winterswijk",
	]);
	assertFinds(
		"Strada Canevascini, 860 or Glorieta Teresa Aguilera 33 Apt. 77",
		[
			"ADDRESS:Strada Canevascini, 860",
			"ADDRESS:Glorieta Teresa Aguilera 33 Apt. 77",
		],
	);
	assertNoLabel(
		"During 2020, Spring 2024 sales rose. Launchpad 2 and Keypad 5 shipped.",
		"ADDRESS",
	);
});

test("structured-pii: an address does not start on the previous line's phone number", () => {
	assertFinds("1-627-663-4648\n5468 Denise Inlet Apt. 892", [
		"PHONE:1-627-663-4648",
		"ADDRESS:5468 Denise Inlet Apt. 892",
	]);
});

test("structured-pii: headings, years and place names are not addresses", () => {
	assertNoLabel("### 3.3 Rollout Path", "ADDRESS");
	assertNoLabel(
		"In 2020, Wall Street rallied. Our 3 Step Approach works.",
		"ADDRESS",
	);
	assertNoLabel("the 1906 Florida Keys hurricane", "ADDRESS");
	assertNoLabel(
		"paused at Constitution Avenue, 21 Air Force planes",
		"ADDRESS",
	);
});

test("structured-pii: French cue words and Québec formats", () => {
	assertFinds("Tél. : 514-555-0123 poste 234", [
		"PHONE:514-555-0123 poste 234",
	]);
	assertFinds("Tél : 5145550123, cellulaire : 4385550199", [
		"PHONE:5145550123",
		"PHONE:4385550199",
	]);
	assertFinds("Mon NAS est 046 454 286.", ["SSN:046 454 286"]);
	assertFinds("Numéro d'assurance sociale : 046-454-286", ["SSN:046-454-286"]);
	assertFinds("Numéro de compte : 1234567 à la caisse", [
		"ACCOUNT_NUMBER:1234567",
	]);
	assertFinds("Compte no 5512345, folio : 123456", [
		"ACCOUNT_NUMBER:5512345",
		"ACCOUNT_NUMBER:123456",
	]);
	assertFinds(
		"Adresse : 1234, rue Sainte-Catherine Ouest, Montréal (Québec) H3B 1A7",
		["ADDRESS:1234, rue Sainte-Catherine Ouest, Montréal (Québec) H3B 1A7"],
	);
	assertFinds("Livrer au 4500, boul. Henri-Bourassa Est, app. 302.", [
		"ADDRESS:4500, boul. Henri-Bourassa Est, app. 302",
	]);
	assertFinds("Le syndicat est au 302-1234 rue Saint-Denis, Montréal", [
		"ADDRESS:302-1234 rue Saint-Denis, Montréal",
	]);
	assertFinds("Chalet au 85, chemin du Lac-Écho, Prévost QC J0R 1T0", [
		"ADDRESS:85, chemin du Lac-Écho, Prévost QC J0R 1T0",
	]);
	assertFinds("Ferme au 2250, rang Saint-Joseph, Sainte-Brigide", [
		"ADDRESS:2250, rang Saint-Joseph, Sainte-Brigide",
	]);
	assertFinds("Code postal G1R 4S9 seulement", ["ADDRESS:G1R 4S9"]);
	assertFinds("Né le 15 janvier 1984 à Laval", ["DATE:15 janvier 1984"]);
});

test("structured-pii: the name after a greeting, but not a role or a group", () => {
	assertFinds("Bonjour Marie,\nVoici la facture.", ["PERSON:Marie"]);
	assertFinds("Hi John Smith! See below.", ["PERSON:John Smith"]);
	assertFinds("Bonjour M. Tremblay,", ["PERSON:Tremblay"]);
	assertFinds("Merci Pierre!", ["PERSON:Pierre"]);
	for (const text of [
		"Bonjour à tous,",
		"Hello Team,",
		"Bonjour Madame,",
		"Dear Valued Customer,",
		"Dear Support Team,",
		"Hi there, thanks",
	]) {
		assertNoLabel(text, "PERSON");
	}
});

test("structured-pii: upper-case street types and non-breaking hyphens", () => {
	assertFinds("Sent: 1234 RUE PRINCIPALE, Laval", [
		"ADDRESS:1234 RUE PRINCIPALE, Laval",
	]);
	assertFinds("Adresse : 1234‑302 Rue Saint‑Denis, Montréal (Québec)", [
		"ADDRESS:1234‑302 Rue Saint‑Denis, Montréal (Québec)",
	]);
});

test("structured-pii: Québec streets written without their type", () => {
	assertFinds("Livraison au 1234 Saint-Laurent Ouest Montréal, Québec", [
		"ADDRESS:1234 Saint-Laurent Ouest Montréal, Québec",
	]);
	assertFinds("RE: 1234 Saint-Denis - fuite", ["ADDRESS:1234 Saint-Denis"]);
	assertFinds("RE: 1234 Sherbrooke Est - infiltration", [
		"ADDRESS:1234 Sherbrooke Est",
	]);
	assertFinds("1234 SHERBROOKE #302, MONTRÉAL, QC", [
		"ADDRESS:1234 SHERBROOKE #302, MONTRÉAL, QC",
	]);
	assertFinds("Unité : 4500 Gatineau apt 5", ["ADDRESS:4500 Gatineau apt 5"]);
	assertFinds("1234, 5e Avenue, Laval", ["ADDRESS:1234, 5e Avenue, Laval"]);
	assertFinds("Rendez-vous au 4500 Gatineau demain", ["ADDRESS:4500 Gatineau"]);
	assertFinds("1234 Rue Foo - Apt 5", ["ADDRESS:1234 Rue Foo - Apt 5"]);
	for (const text of [
		"au 15 Mars 2024",
		"au 15 Mars prochain",
		"Le budget 2024 Est approuvé",
		"In 2020, Wall Street rallied.",
	]) {
		assertNoLabel(text, "ADDRESS");
	}
	// A unit word is whole: "approuvé", "appartements" and "Aptitude" are not units.
	assertFinds("1234 rue Foo, approuvé hier", ["ADDRESS:1234 rue Foo"]);
	assertFinds("1234 rue Foo, appartements à louer", ["ADDRESS:1234 rue Foo"]);
	assertFinds("12 Main Street Aptitude test", ["ADDRESS:12 Main Street"]);
});

test("structured-pii: organisations marked by a syndicate cue or a legal suffix", () => {
	assertFinds("RE: SDC Le Boisé - facture", ["ORG:SDC Le Boisé"]);
	assertFinds("Syndicat de la copropriété Les Jardins du Parc", [
		"ORG:Syndicat de la copropriété Les Jardins du Parc",
	]);
	assertFinds("SYNDICAT DES COPROPRIÉTAIRES ABC", [
		"ORG:SYNDICAT DES COPROPRIÉTAIRES ABC",
	]);
	assertFinds("Bonjour Gestion Tremblay inc., merci.", [
		"ORG:Gestion Tremblay inc.",
	]);
	assertFinds("Signé : Construction Lavoie immobilier inc.", [
		"ORG:Construction Lavoie immobilier inc.",
	]);
	assertFinds("9123-4567 Québec inc. et Fasken S.E.N.C.R.L.", [
		"ORG:9123-4567 Québec inc.",
		"ORG:Fasken S.E.N.C.R.L.",
	]);
	assertFinds("Acme Corp. and Globex Ltd. and Initech LLC", [
		"ORG:Acme Corp.",
		"ORG:Globex Ltd.",
		"ORG:Initech LLC",
	]);
	assertNoLabel(
		"This is Incorporated into the plan. Quarterly Income rose. The syndicate met. Merci, Jean",
		"ORG",
	);
});

test("structured-pii: French amounts, article numbers and meeting notes are not identifiers", () => {
	for (const text of [
		"Le compte de taxes de 2024 est de 3 456,78 $.",
		"Solde du compte : 12 345,67 $",
		"Voir l'article 1072 du Code civil et la résolution 2024-03.",
		"La réunion aura lieu le 15 à 19 h; 25 copropriétaires sur 76 étaient présents.",
		"Le budget 2025 prévoit 125 000 $ pour la toiture.",
	]) {
		assert.deepEqual(found(text), [], `nothing expected in ${text}`);
	}
});

test("structured-pii: long runs without an @ stay fast", () => {
	const started = performance.now();
	detector.detect(`blob ${"A".repeat(100_000)} end`);
	const elapsed = performance.now() - started;
	assert.ok(
		elapsed < 1500,
		`100k-character token took ${elapsed.toFixed(0)} ms`,
	);
});

test("structured-pii: built-in place names, however they are written", () => {
	assertFinds("La réunion est à Saint-Jean-sur-Richelieu demain.", [
		"LOCATION:Saint-Jean-sur-Richelieu",
	]);
	assertFinds("Elle déménage à Newfoundland and Labrador cet été.", [
		"LOCATION:Newfoundland and Labrador",
	]);
	assertFinds("Livraison à Ste-Foy, puis à Sainte Foy.", [
		"LOCATION:Ste-Foy",
		"LOCATION:Sainte Foy",
	]);
	assertFinds("He moved from Montreal to QUEBEC last year.", [
		"LOCATION:Montreal",
		"LOCATION:QUEBEC",
	]);
	assertFinds("Nos bureaux de l'Estrie et d'Alma ferment.", [
		"LOCATION:Estrie",
		"LOCATION:Alma",
	]);
	assertFinds("Bienvenue à L'Assomption et à Val-d'Or.", [
		"LOCATION:L'Assomption",
		"LOCATION:Val-d'Or",
	]);
	assertFinds("Vol vers la République dominicaine.", [
		"LOCATION:République dominicaine",
	]);
});

test("structured-pii: place names are not read into ordinary words or longer names", () => {
	for (const text of [
		"Hydro-Québec a coupé le courant.",
		"Il travaillait chez Québec-Téléphone.",
		"le nom laval est en minuscules",
		"La tuque de Marie est rouge. La plaine est grande.",
		"Nice to meet you. Price: 28 $ per unit.",
	]) {
		assertNoLabel(text, "LOCATION");
	}
});

test("structured-pii: a town inside a street address stays part of the address", () => {
	const text =
		"Adresse : 1234, rue Sainte-Catherine Ouest, Montréal (Québec) H3B 1A7";
	assertNoLabel(text, "LOCATION");
	assert.ok(
		found(text).some(
			(span) => span.startsWith("ADDRESS:") && span.includes("Montréal"),
		),
		`expected one ADDRESS span through the town, got ${JSON.stringify(found(text))}`,
	);
});

test("structured-pii: built-in organisation names", () => {
	assertFinds(
		"Votre facture TELUS Mobilité est prête. Hydro-Québec a coupé le courant.",
		["ORG:TELUS Mobilité", "ORG:Hydro-Québec"],
	);
	assertFinds(
		"Virement reçu de la Banque Nationale et de la Caisse Desjardins.",
		["ORG:Banque Nationale", "ORG:Caisse Desjardins"],
	);
	assertFinds("Your Videotron and Revenu Quebec notices arrived.", [
		"ORG:Videotron",
		"ORG:Revenu Quebec",
	]);
});

test("structured-pii: product names and lower-case words are not listed organisations", () => {
	for (const text of [
		"Exportez le rapport depuis QuickBooks et payez par Interac.",
		"La cloche (bell) sonne; le maxi format est en rupture.",
		"Ouvrez Instagram ou Google pour voir la publication.",
	]) {
		assertNoLabel(text, "ORG");
	}
});

test("structured-pii: an organisation named after a cue word", () => {
	assertFinds("Nous vous contactons de la part de Toitures Boréal.", [
		"ORG:Toitures Boréal",
	]);
	assertFinds(
		"Un paiement à Climatisation Nordique nécessite votre approbation.",
		["ORG:Climatisation Nordique"],
	);
	assertFinds("Relevé de compte de Lavage Haute-Ville", [
		"ORG:Lavage Haute-Ville",
	]);
	assertFinds("Mme Roy, présidente d’Électro Rapide, vous écrit.", [
		"ORG:Électro Rapide",
	]);
	assertFinds("I am writing on behalf of Granite Ridge Builders.", [
		"ORG:Granite Ridge Builders",
	]);
	// "chez" inside a surname is no cue.
	assertNoLabel("Carlos Sanchez Martin a appelé.", "ORG");
});

test("structured-pii: the vendor printed under an invoice number", () => {
	assertFinds(
		"DÉTAILS\r\nINVOICE Nº 1234\r\nDéneigement Alpin\r\n\r\nÉCHÉANCE 16/04/2026",
		["ORG:Déneigement Alpin"],
	);
	assertFinds(
		"FACTURE AB0012345\r\nPLOMBERIE RAPIDE LAVAL (PRL)\r\n\r\nDUE 13/03/2026",
		["ORG:PLOMBERIE RAPIDE LAVAL (PRL)"],
	);
	assertNoLabel("Facture 2024\r\nBonjour Marie,", "ORG");
});

test("structured-pii: a Québec business name led or ended by its trade", () => {
	assertFinds(
		"Gestion Boréal a envoyé la soumission de Plomberie Rapide Laval.",
		["ORG:Gestion Boréal", "ORG:Plomberie Rapide Laval"],
	);
	assertFinds(
		"Le relevé de Tremblay Immobilier et de Nordik Gestion est joint.",
		["ORG:Tremblay Immobilier", "ORG:Nordik Gestion"],
	);
	for (const text of [
		"This Construction Contract outlines the Product Design work.",
		"Our Quality Assurance Plan follows.",
		"Votre Courtier Immobilier vous rappellera.",
	]) {
		assertNoLabel(text, "ORG");
	}
});

test("structured-pii: names after a title, a mention, an initial or a sign-off", () => {
	assertFinds("Hier, M. Gagnon a appelé et Mme Roy aussi.", [
		"PERSON:Gagnon",
		"PERSON:Roy",
	]);
	assertFinds("@Marie Tremblay, peux-tu confirmer?", ["PERSON:Marie Tremblay"]);
	assertFinds("Présents : P. Lavoie, F. Pouliot-Gagnon", [
		"PERSON:P. Lavoie",
		"PERSON:F. Pouliot-Gagnon",
	]);
	assertFinds("Merci de votre aide.\n\nBonne journée,\nSophie Lambert\n", [
		"PERSON:Sophie Lambert",
	]);
	for (const text of [
		"await this.getFromCache(W.Root);",
		"Situé au 45.5 N, 73.6 W. Then turn left.",
		"Plan :\nI. Résumé\nII. Budget",
		"Code ID-619-B. Production starts Monday.",
		"Thanks for reading.\n\nBest,\nYour Fitness Coach\n",
		"Merci!\n\nCordialement,\nL'équipe Nordik\n",
		"Follow us: @AthleticaUSA",
	]) {
		assertNoLabel(text, "PERSON");
	}
});

test("structured-pii: masked account numbers and client numbers", () => {
	assertFinds("Votre paiement par la carte ******829 est confirmé.", [
		"ACCOUNT_NUMBER:******829",
	]);
	assertFinds("Compte XXXX-1234 débité.", ["ACCOUNT_NUMBER:XXXX-1234"]);
	assertFinds("Numéro de client : 11XXXX878", ["ACCOUNT_NUMBER:11XXXX878"]);
	assertFinds("Customer number: 4471029", ["ACCOUNT_NUMBER:4471029"]);
	for (const text of [
		"Mot de passe : ********",
		"Cliente depuis 2019.",
		"xxxx 12",
	]) {
		assertNoLabel(text, "ACCOUNT_NUMBER");
	}
});

test("structured-pii: many capitalised words stay fast", () => {
	const started = performance.now();
	detector.detect("Montréal Saint Jean Rue Avenue ".repeat(20_000));
	const elapsed = performance.now() - started;
	assert.ok(
		elapsed < 1500,
		`100k capitalised words took ${elapsed.toFixed(0)} ms`,
	);
});
