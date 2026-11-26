import { organisationNameSpans } from "./organisation-names.js";
import { placeNameSpans } from "./place-names.js";
import type { BrowserPiiSpan, LocalPiiDetector } from "./types.js";

interface Pattern {
	label: string;
	re: RegExp;
	/** Extra check on the matched value; a match that fails it is dropped. */
	valid?: (value: string) => boolean;
}

/** A value announced by a cue word: "Phone: 0268 571418", "SSNs 123-45-6789, 987-65-4321". */
interface KeyedField {
	label: string;
	cue: RegExp;
	minDigits: number;
	maxDigits: number;
	/** Also accept a short clause before the value: "account number for this loan is …". */
	clause?: boolean;
}

// Street types: USPS suffix names plus distinctive UK, Australian and Indian ones. Words common
// in other phrases ("Approach", "Retreat", "Key") stay out: "3 Step Approach" is no address.
const STREET_SUFFIX = [
	"Alley",
	"Alleyway",
	"Amble",
	"Annex",
	"Arcade",
	"Avenue",
	"Ave",
	"Bend",
	"Bluffs?",
	"Boulevarde?",
	"Blvd",
	"Brae",
	"Branch",
	"Bridge",
	"Broadway",
	"Brooks?",
	"Burgs?",
	"Bypass",
	"Byway",
	"Camp",
	"Canyon",
	"Cape",
	"Causeway",
	"Centre",
	"Center",
	"Chase",
	"Chowk",
	"Circle",
	"Cir",
	"Circuit",
	"Cliffs?",
	"Close",
	"Colonnade",
	"Commons?",
	"Concourse",
	"Corners?",
	"Corso",
	"Course",
	"Courts?",
	"Courtyard",
	"Ct",
	"Cove",
	"Creek",
	"Crescent",
	"Cres",
	"Crest",
	"Crossing",
	"Crossway",
	"Dale",
	"Drives?",
	"Driveway",
	"Dr",
	"Entrance",
	"Esplanade",
	"Estates?",
	"Expressway",
	"Extensions?",
	"Fairway",
	"Falls?",
	"Ferry",
	"Fields?",
	"Flats?",
	"Fords?",
	"Forest",
	"Forges?",
	"Forks?",
	"Fort",
	"Freeway",
	"Gardens?",
	"Gateway",
	"Glade",
	"Glens?",
	"Grange",
	"Greens?",
	"Groves?",
	"Gully",
	"Harbou?rs?",
	"Haven",
	"Heights",
	"Hills?",
	"Hollow",
	"Inlet",
	"Islands?",
	"Isle",
	"Junction",
	"Knolls?",
	"Lakes?",
	"Landing",
	"Lane",
	"Laneway",
	"Ln",
	"Lights?",
	"Loaf",
	"Locks?",
	"Lodge",
	"Lookout",
	"Loop",
	"Mall",
	"Marg",
	"Manors?",
	"Meadows?",
	"Meander",
	"Mews",
	"Mills?",
	"Mission",
	"Motorway",
	"Mount",
	"Mountains?",
	"Nagar",
	"Neck",
	"Orchard",
	"Oval",
	"Overpass",
	"Parade",
	"Parks?",
	"Parklands",
	"Parkway",
	"Pkwy",
	"Pass",
	"Passage",
	"Path",
	"Pathway",
	"Pike",
	"Pines?",
	"Place",
	"Pl",
	"Plains?",
	"Plaza",
	"Point",
	"Ports?",
	"Prairie",
	"Promenade",
	"Quadrant",
	"Quays?",
	"Ranch",
	"Rapids?",
	"Ridges?",
	"Ridgeway",
	"Rise",
	"River",
	"Roads?",
	"Roadside",
	"Roadway",
	"Rd",
	"Round",
	"Row",
	"Run",
	"Shoals?",
	"Shores?",
	"Skyway",
	"Springs?",
	"Spurs?",
	"Square",
	"Sq",
	"Station",
	"Strand",
	"Stravenue",
	"Stream",
	"Street",
	"St",
	"Summit",
	"Terrace",
	"Ter",
	"Thoroughfare",
	"Tor",
	"Trace",
	"Track",
	"Trafficway",
	"Trail",
	"Trl",
	"Tunnel",
	"Turnpike",
	"Underpass",
	"Unions?",
	"Valleys?",
	"Viaduct",
	"Views?",
	"Villages?",
	"Ville",
	"Vista",
	"Walks?",
	"Walkway",
	"Wall",
	"Way",
	"Wells?",
	"Wharf",
	"Wynd",
	"Rue",
	"Calle",
	"Camino",
	"Strasse",
	"Straße",
];
// "County Rd 86"; a lowercase street type ("15 King garden") only right before a comma or line end.
const SUFFIX = String.raw`(?:(?:Road|Rd|Route|Highway|Hwy)\.?[ \t]+\d{1,4}\b|(?:${STREET_SUFFIX.join("|")})\b\.?|(?:${STREET_SUFFIX.map(lowerFirst).join("|")})\b(?=\s*(?:,|\n|$)))`;
const STREET_NAME_WORD = String.raw`(?:[A-Z][A-Za-z0-9'.-]+|[A-Z]{1,3}|\d{1,4}(?:st|nd|rd|th)?)`;
const DIRECTION = String.raw`(?:[ \t]+(?:N|S|E|W|NE|NW|SE|SW|North|South|East|West)\b)?`;
const UNIT = String.raw`(?:(?:Apt|Apartment|Suite|Ste|Unit|Flat|Studio|Level|Floor|Fl|Room|Rm|Building|Bldg)(?:\.|(?![\p{L}]))\s*#?|#\s*)[A-Za-z0-9-]{1,8}(?![\p{L}\p{N}])`;
// A dot only inside an abbreviation followed by more of the name ("St. Bethanymouth"), so a
// sentence's full stop stays out of the span.
// A whole word only: "HX1 4UJ" is a postcode, not the town "HX", and "Montréal" is not "Montr".
const PLACE_WORD = String.raw`\p{Lu}[\p{L}'-]*(?:\.(?=[ \t]+\p{Lu}))?(?![\p{L}\p{N}'-])`;
const PLACE_WORDS = String.raw`${PLACE_WORD}(?:[ \t]+${PLACE_WORD}){0,3}`;
// US ZIP, Canadian and UK (HX1 4UJ, SW1A 1AA) postcodes.
const POSTCODE = String.raw`(?:\d{5}(?:-\d{4})?|[A-Z]\d[A-Z][ -]?\d[A-Z]\d|[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2})`;
const COUNTRY = String.raw`(?:USA|U\.S\.A\.|United States|UK|United Kingdom|Canada|Australia|France|Belgique|Suisse|Deutschland|Germany)(?![\p{L}\p{N}])`;
const STREET_ADDRESS = new RegExp(
	// Street names stay on one line: a phone number's last digits are no house number for the next line.
	String.raw`(?:(?<![\d.])\b(?:${UNIT},?[ \t]+)?\d{1,6}(?:\/\d{1,6})?[A-Za-z]?|\bNo\.[ \t]*\d{1,5}[A-Za-z]?,|\b${UNIT},)[ \t]+(?:${STREET_NAME_WORD}[ \t]+){1,7}${SUFFIX}${DIRECTION}(?:,?\s+${UNIT})?(?:,\s*(?:${PLACE_WORDS}|(?:${POSTCODE}|\d{4})\b)){0,3}(?:\s+${POSTCODE}\b(?:,[ \t]*${COUNTRY})?)?`,
	"gmu",
);
// "-pad" stays out: "Launchpad 2" and "Keypad 5" are no streets.
// A bare "-ring" stays out too ("During 2020", "Spring 2024"); "Theodor-Heuss-Ring 1" counts.
const ONE_WORD_STREET_NAME = String.raw`\p{Lu}[\p{L}-]*?(?:gatan|vägen|gränd|torget|stigen|gade|vej|veien|gata|straat|gracht|weg|laan|dreef|baan|steeg|kade|singel|plein|dijk|strasse|straße|gasse|platz|[Aa]llee|str\.|-(?:Ring|Platz|Weg|Gasse|Straße|Strasse))`;
const HOUSE_NUMBER = String.raw`\d{1,5}(?:\/\d{1,3})?[a-z]?`;
// A town is no town when a house number follows it: "Linkestr. 92, Theodor-Heuss-Ring 1".
const ONE_WORD_STREET = new RegExp(
	String.raw`(?<![\p{L}\p{N}])(?:${ONE_WORD_STREET_NAME}[ \t]+${HOUSE_NUMBER}|${HOUSE_NUMBER}[ \t]+${ONE_WORD_STREET_NAME})(?![\p{L}\p{N}])(?:,?[ \t]*${UNIT})?(?:,[ \t]*(?:${POSTCODE}|\d{3} \d{2}|\d{4,5})(?![\p{L}\p{N}])(?:[ \t]+${PLACE_WORDS})?)?(?:,[ \t]*${PLACE_WORDS}(?![ \t]*\d))?|\b\d{1,5}\s+\p{Lu}\p{Ll}+-(?:ro|gil|daero)\b`,
	"gu",
);
// Organisations with an unmistakable marker: a condo-syndicate cue before the name ("SDC Le
// Boisé", "Syndicat de la copropriété Les Jardins") or a legal suffix after it ("Gestion Tremblay
// inc.", "9123-4567 Québec inc."). A greeting or mail header word does not start the name.
const ORG_NAME_WORD = String.raw`(?:\p{Lu}[\p{L}\p{N}'’&.-]*|\d{1,6}(?:-\d{1,6})?)`;
const ORG_DESCRIPTOR =
	"(?:immobili[eè]re?|gestion|construction|services?|management|conseils?|entreprises?|solutions|technologies|transport|distribution|holding|investissements?|de|du|des|la|le|les|et|&|-)";
const LEGAL_SUFFIX = String.raw`(?:(?:[Ii]nc|INC|[Ll]t[ée]e|LT[ÉE]E|[Ll]td|LTD|[Cc]orp|CORP)\.?|Incorporated|Corporation|LLC|L\.L\.C\.|[Ll]imit[ée]e|LIMIT[ÉE]E|Limited|S\.[ \t]?E\.[ \t]?N\.[ \t]?C\.(?:[ \t]?R\.[ \t]?L\.)?|SENC(?:RL)?|s\.e\.n\.c\.(?:r\.l\.)?)`;
const NOT_A_NAME_START = String.raw`(?!(?:Bonjour|Bonsoir|Hello|Hi|Dear|Ch[èe]re?s?|Merci|Thanks|Thank|RE|Re|TR|Tr|Fwd|FW|Fw|De|From|To|Cc|Objet|Subject|Attention|Attn)(?![\p{L}\p{N}]))`;
const SUFFIXED_ORG = new RegExp(
	String.raw`(?<![\p{L}\p{N}])${NOT_A_NAME_START}${ORG_NAME_WORD}(?:[ \t]+(?:${ORG_NAME_WORD}|${ORG_DESCRIPTOR})){0,5}[ \t]*,?[ \t]+${LEGAL_SUFFIX}(?![\p{L}\p{N}])`,
	"gu",
);
const SYNDICATE_CUE = String.raw`(?:SDC|Sdc|S\.D\.C\.|[Ss]yndicat(?:[ \t]+(?:de[ \t]+la[ \t]+copropri[ée]t[ée]|des[ \t]+copropri[ée]taires))?|SYNDICAT(?:[ \t]+(?:DE[ \t]+LA[ \t]+COPROPRI[EÉ]T[EÉ]|DES[ \t]+COPROPRI[EÉ]TAIRES))?)`;
const SYNDICATE_ORG = new RegExp(
	String.raw`(?<![\p{L}\p{N}])${SYNDICATE_CUE}[ \t]+(?:(?:du|de|des|la|le|les|DU|DE|DES|LA|LE|LES)[ \t]+|[LlDd]['’])?${ORG_NAME_WORD}(?:[ \t]+(?:${ORG_NAME_WORD}|de|du|des|la|le|les|et|sur)){0,3}`,
	"gu",
);
// A name after words that introduce an organisation: "de la part de Toitures Boréal", "paiement à
// Climatisation Nordique", "Relevé de compte de Lavage Haute-Ville", "on behalf of Granite Ridge
// Builders". The name runs over capitalised words only: "paiement pour Entretien ménager" stops
// after "Entretien".
const CUED_NAME_WORD = String.raw`\p{Lu}[\p{L}\p{N}&'’-]*`;
const ORG_CUE = String.raw`(?:de la part d[e’']|au nom d[e’']|chez|présidente? d[e’']|directeur d[e’']|[Jj]e dirige|paiement (?:pour|à)|[Ff]acture (?:n[º°o] ?)?\d+ de|[Rr]elevé de compte de|auprès d[e’']|membre d[e’']|employée? d[e’']|représentante? d[e’']|propriétaire d[e’']|on behalf of|[Ss]omeone at|work(?:s|ing)? (?:at|for)|payment (?:to|for)|invoice from|[Ff]rom the team at|CEO of|founder of)`;
const CUED_ORG = new RegExp(
	String.raw`(?<![\p{L}\p{N}])${ORG_CUE}[ \t]*${NOT_A_NAME_START}(${CUED_NAME_WORD}(?:[ \t]+${CUED_NAME_WORD}){0,4})`,
	"gu",
);
// The vendor printed under an invoice number: "INVOICE Nº 1234\nDéneigement Alpin",
// "FACTURE AB0012345\nPLOMBERIE RAPIDE LAVAL (PRL)".
const INVOICE_ORG = new RegExp(
	String.raw`(?:INVOICE|FACTURE|Invoice|Facture)[ \t]+(?:N[º°o]\.?[ \t]*)?[A-Z]{0,6}\d{3,}\s+${NOT_A_NAME_START}(${CUED_NAME_WORD}(?:[ \t]+(?:${CUED_NAME_WORD}|\(\p{Lu}+\))){0,4})`,
	"gu",
);
// A Québec business name led by its trade: "Gestion Tremblay", "Plomberie Rapide Laval",
// "Protection incendie Boréal", "Les Entreprises Gagnon". French trade words only: "Construction
// Contract" and "Ventilation System" are English headings.
const TRADE_WORD = String.raw`(?:Gestion|Groupe|Les Entreprises|Entreprises|Plomberie|Électricité|Electricite|Toitures?|Nettoyage|Sécurité|Securite|Protection [Ii]ncendie|Rénovations?|Peinture|Déneigement|Paysagement|Ascenseurs|Serrurerie|Chauffage|Climatisation|Éclairage|Eclairage|Aménagement)`;
const TRADE_LED_ORG = new RegExp(
	String.raw`(?<![\p{L}\p{N}])${TRADE_WORD}[ \t]+${NOT_A_NAME_START}${CUED_NAME_WORD}(?:[ \t]+${CUED_NAME_WORD}){0,3}`,
	"gu",
);
// ... or ending with it: "Lavage Boréal Environnement", "Tremblay Immobilier", "Nordik Gestion".
// French trade words only: English title-case headings end in "Design", "Solutions" or
// "Technologies" ("Product Design"). A job title ("Votre Courtier Immobilier") or a generic phrase
// ("Gestion Immobilière") is no name.
const TRADE_TAIL =
	"(?:Immobilier|Immobilière|Environnement|Électrique|Plomberie|Gestion|Assurances|Ascenseurs|Toitures|Rénovation|Entretien)";
const TRADE_TAILED_ORG = new RegExp(
	String.raw`(?<![\p{L}\p{N}])${NOT_A_NAME_START}(?!(?:Courti[eè]re?|Agente?|Conseill[eè]re?|Gestion|Groupe|Services?|Votre|Notre|Your|Our|The|This|Le|La|Les|Ce|Cette|Un|Une)[ \t])${CUED_NAME_WORD}(?:[ \t]+${CUED_NAME_WORD}){0,2}[ \t]+${TRADE_TAIL}(?![\p{L}\p{N}])`,
	"gu",
);
// The name after a greeting, up to a comma, "!" or the line end: "Bonjour Marie,", "Hi John
// Smith!", "Bonjour M. Tremblay,". Roles and groups ("Dear Valued Customer", "Hello Team",
// "Bonjour Madame") are not names.
const GREETING =
	"(?:[Bb]onjour|[Bb]onsoir|[Ss]alut|[Aa]ll[oô]|[Hh]i|[Hh]ello|[Hh]ey|[Dd]ear|[Cc]h[èe]re?s?|[Mm]erci|[Tt]hanks|[Tt]hank you|[Gg]ood morning|[Bb]on matin)";
const NOT_A_GREETED_NAME = new Set(
	"madame monsieur mesdames messieurs mme team équipe equipe all everyone tous toutes sir madam there again beaucoup encore client clients cliente customer customers valued policyholder policyholders support owner owners vehicle property beneficiary beneficiaries employee employees voter voters insurance provider stakeholder stakeholders account holder holders user users bank tenant tenants investor investors cardholder claimant claims department commission election specialist funder funders member members resident residents colleague colleagues partner partners friend friends manager applicant candidate patient parent parents student students board committee staff personnel admin administrator subscriber subscribers reader readers guest guests service services locataire locataires copropriétaire copropriétaires propriétaire propriétaires résident résidents membre membres collègue collègues partenaire partenaires administrateur administrateurs conseil comité gestionnaire".split(
		" ",
	),
);
const GREETED_NAME = new RegExp(
	String.raw`(?<![\p{L}])${GREETING}[ \t]+(?:(?:M\.|Mme|Mr\.?|Mrs\.?|Ms\.?|Dr\.?|Me)[ \t]+)?(\p{Lu}[\p{Ll}'’-]+(?:[ \t]+\p{Lu}[\p{Ll}'’-]+)?)(?=[ \t]*(?:[,!:]|\r?\n|$))`,
	"gu",
);
// A name after a title, the title left out: "M. Tremblay", "Mme Roy", "Monsieur Gagnon", "Dr. Smith".
const TITLED_NAME =
	/(?<![\p{L}\p{N}])(?:M\.|Mme|Mlle|Monsieur|Madame|Mr\.?|Mrs\.?|Ms\.?|Dr\.?)[ \t]+(\p{Lu}[\p{Ll}'’-]+(?:[ \t]+\p{Lu}[\p{Ll}'’-]+)?)/gu;
// A mention in a message: "@Marie Tremblay, peux-tu ...". Not the domain of an email address, not
// a handle ("@AthleticaUSA").
const MENTIONED_NAME =
	/(?<![\p{L}\p{N}.])@(\p{Lu}[\p{Ll}'’-]+(?:[ \t]+\p{Lu}[\p{Ll}'’-]+)?)(?![\p{L}\p{N}_])/gu;
// An initial and a surname: "J. Tremblay", "F. Pouliot-Gagnon". Not "M." (the title Monsieur),
// not at a line start ("A. Les travaux", "I. Résumé" number an outline), not code ("W.Root"),
// not a compass point or a code's last letter ("45.5 N, 73.6 W. Then", "ID-619-B. Next").
const INITIAL_NAME =
	/(?<=[^\r\n])(?<![\p{L}\p{N}.-])(?<!\d[ \t])(?!M\.)\p{Lu}\.[ \t]+(?!(?:Les|La|Le|Des|Du|Ce|Il|Elle|The|This|That|These|It|If|In|On|At|For|And|But|We|You)(?![\p{L}\p{N}]))\p{Lu}\p{Ll}+(?:-\p{Lu}\p{Ll}+)?/gu;
// The name on its own line under a sign-off: "Bonne journée,\nMarie Tremblay"; not a team or role
// ("Best,\nYour Banking Team").
const SIGN_OFF =
	"(?:Cordialement|Bien à vous|Bien a vous|Bonne journée|Bonne fin de journée|Bonne soirée|Salutations|Au plaisir|Merci beaucoup|Merci|Regards|Best regards|Kind regards|Best|Thanks|Thank you|Sincerely|Cheers)";
const SIGNED_NAME = new RegExp(
	String.raw`${SIGN_OFF}[ \t]*[,!.]?[ \t]*\r?\n(?:[ \t]*\r?\n)*[ \t]*(?!(?:Your|Our|The|Votre|Notre|Le|La|Les)(?![\p{L}\p{N}])|L['’])(\p{Lu}[\p{Ll}'’-]+(?:[ \t]+\p{Lu}[\p{L}'’-]+){0,2})(?=[ \t]*(?:\r?\n|$))`,
	"gu",
);
/** Roles and groups ("Madame Gestionnaire", "Hello Team") are not names. */
function isPersonName(name: string): boolean {
	return !name
		.split(/[ \t]+/)
		.some((word) => NOT_A_GREETED_NAME.has(word.toLowerCase()));
}
const PHONE_EXTENSION = String.raw`(?:\s*(?:x|ext\.?|[Pp]oste)\s*\d{1,6})?`;
// French and Québec formats: 51 Rue du Four, 75006 Paris; 4500, boul. Henri-Bourassa Est, app. 302,
// Montréal (Québec) H2B 1T4
const FR_STREET_TYPE = String.raw`(?:[Rr]ue|[Bb]oul(?:evard)?\.?|[Aa]v(?:enue)?\.?|[Cc]h(?:emin)?\.?|[Rr]ang|[Mm]ont[ée]e|[Cc][ôo]te|[Cc]roissant|[Tt]errasse|[Pp]romenade|[Pp]lace|[Rr]oute|[Aa]utoroute|[Qq]uai|[Aa]ll[ée]e|[Ii]mpasse|[Rr]uelle|Calle|RUE|BOUL(?:EVARD)?\.?|AV(?:ENUE)?\.?|CH(?:EMIN)?\.?|RANG|MONT[ÉE]E|C[ÔO]TE|ROUTE)`;
// A name word may end in an abbreviation's dot ("Ste. Rose") but not in a sentence's full stop.
const FR_NAME_WORD = String.raw`\p{Lu}[\p{L}\p{N}'’\u2010\u2011-]*(?:\.(?=[ \t]+\p{Lu}))?`;
const FR_PLACE_WORD = String.raw`\p{Lu}[\p{L}'’-]*(?![\p{L}\p{N}'’-])`;
// A unit word is whole ("app. 5", "bureau 200"), never the start of a longer word ("approuvé").
const FR_UNIT = String.raw`(?:[Aa]pp(?:artement)?|[Aa]pt|[Bb]ureau|[Ll]ocal|[Ss]uite|[Uu]nit[ée]|[Ll]ogement)(?:\.|(?![\p{L}]))[ \t]*#?[ \t]*[A-Za-z0-9-]{1,6}(?![\p{L}\p{N}])`;
const CA_PROVINCE = String.raw`(?:\((?:Québec|Qc|QC|Ontario|Ont\.)\)|(?:QC|Qc|ON|NB|NS|PE|NL|MB|SK|AB|BC|Québec|Quebec|Ontario)(?![\p{L}\p{N}]))`;
// Canadian postal codes use neither D, F, I, O, Q nor U, and no W or Z in first position.
const CA_POSTCODE = String.raw`[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][ -]?\d[ABCEGHJ-NPRSTV-Z]\d`;
const FR_TOWN = String.raw`${FR_PLACE_WORD}(?:[ \t]+${FR_PLACE_WORD}){0,3}`;
// What may follow a street: a unit (also after a dash), a French postcode and town, a town (with
// a comma, or without one when a province follows), a province, a Canadian postcode, a country.
const FR_ADDRESS_TAIL = String.raw`(?:,?[ \t]*(?:[-–][ \t]*)?${FR_UNIT})?(?:,?\s*\d{5},?[ \t]+${FR_PLACE_WORD}(?:[ \t-]+${FR_PLACE_WORD}){0,3}(?:[ \t]+CEDEX(?:[ \t]+\d{1,2})?)?)?(?:,[ \t]*${FR_TOWN}|[ \t]+${FR_TOWN}(?=[ \t]*,?[ \t]*${CA_PROVINCE}))?(?:[ \t]*,?[ \t]*${CA_PROVINCE})?(?:[ \t]*,?[ \t]*${CA_POSTCODE}(?![\p{L}\p{N}]))?(?:,[ \t]*${COUNTRY})?`;
const FR_HOUSE_NUMBER = String.raw`(?<![\p{L}\p{N}.,\u2010\u2011-])(?:\d{1,5}[\u2010\u2011-])?\d{1,6}`;
const FR_ADDRESS = new RegExp(
	String.raw`${FR_HOUSE_NUMBER}[A-Za-z]?,?[ \t]+${FR_STREET_TYPE}[ \t]+(?:(?:de|du|des|la|le)[ \t]+|[dl]['’]){0,2}${FR_NAME_WORD}(?:[ \t]+(?:(?:de|du|des|la|le|et|sur|aux?)[ \t]+|[dl]['’])?${FR_NAME_WORD}){0,4}${FR_ADDRESS_TAIL}`,
	"gu",
);
// Québec streets written without their type ("1234 Sherbrooke"), taken only with a sign that they
// are streets: a Saint-name ("1234 Saint-Laurent"), a direction ("1234 Sherbrooke Est"), a unit
// ("1234 Sherbrooke #302", "… apt 5"), a French ordinal ("1234, 5e Avenue"), or "au", "du" or
// "Adresse :" before the number ("au 4500 Gatineau"; not "au 15 Mars").
const QC_NAME = String.raw`\p{Lu}[\p{L}'’\u2010\u2011-]*`;
const QC_DIRECTION = String.raw`(?:Est|Ouest|Nord|Sud|EST|OUEST|NORD|SUD)(?![\p{L}\p{N}])`;
const QC_UNIT = String.raw`(?:#[ \t]*|(?:[Aa]pt|APT|[Aa]pp|APP|[Uu]nit|UNIT|[Ss]uite|SUITE|[Bb]ureau|[Ll]ocal)(?:\.|(?![\p{L}]))[ \t]*#?[ \t]*)[A-Za-z0-9-]{1,6}(?![\p{L}\p{N}])`;
const MONTH_NAME = String.raw`(?:Janvier|F[ée]vrier|Mars|Avril|Mai|Juin|Juillet|Ao[ûu]t|Septembre|Octobre|Novembre|D[ée]cembre|January|February|March|April|May|June|July|August|September|October|November|December)(?![\p{L}])`;
const QC_STREET_WITHOUT_TYPE = new RegExp(
	String.raw`${FR_HOUSE_NUMBER}[ \t]+(?:(?:Saint|Sainte|St|Ste|SAINT|SAINTE|ST|STE)[\u2010\u2011-]${QC_NAME}(?:[ \t]+${QC_DIRECTION})?${FR_ADDRESS_TAIL}|${QC_NAME}(?:[ \t]+${QC_NAME})?[ \t]+${QC_DIRECTION}${FR_ADDRESS_TAIL}|${QC_NAME}(?:[ \t]+${QC_NAME}){0,2},?[ \t]*${QC_UNIT}${FR_ADDRESS_TAIL})|${FR_HOUSE_NUMBER},?[ \t]+\d{1,3}(?:e|er|re|ème|eme)[ \t]+(?:[Aa]venue|AVENUE|[Aa]ve\.?|[Rr]ue|RUE|[Rr]ang|RANG)(?![\p{L}])${FR_ADDRESS_TAIL}|(?<=(?:(?<![\p{L}])(?:[Aa]u|[Dd]u)|[Aa]dresse[ \t]*:)[ \t]+)\d{1,6}[ \t]+(?!${MONTH_NAME})${QC_NAME}(?:[ \t]+${QC_NAME}){0,2}${FR_ADDRESS_TAIL}`,
	"gu",
);

const PATTERNS: Pattern[] = [
	{
		// Start only where a local part can begin: without the lookbehind every character of a
		// long run with no "@" (a pasted base64 blob) restarts the scan, which takes seconds.
		label: "EMAIL",
		re: /(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
	},
	{
		label: "URL",
		re: /https?:\/\/[^\s<>"']+|ftp:\/\/[^\s<>"']+/g,
	},
	// Before the phone patterns: on an equal span the earlier pattern's label wins (058-63-2470).
	{
		label: "SSN",
		re: /\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/g,
	},
	{
		// UK National Insurance number: QQ 12 34 56 C, AB123456C
		label: "SSN",
		re: /\b[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-Z]\b/g,
	},
	{
		label: "PHONE",
		re: new RegExp(
			String.raw`(?:(?:\+|00)?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}${PHONE_EXTENSION}`,
			"g",
		),
	},
	{
		// International: +44 (0)151 496 0594, +91-98765-43210, +910492985099
		label: "PHONE",
		re: new RegExp(
			String.raw`(?<![\p{L}\p{N}+])\+\d{1,3}(?:[ .-]?\(?\d{1,5}\)?){2,6}${PHONE_EXTENSION}(?![\p{L}\p{N}])`,
			"gu",
		),
		valid: (value) => digitCount(value) >= 8 && digitCount(value) <= 21,
	},
	{
		// National numbers with a trunk 0: 01273 335214, 06 12 34 56 78, (07)-1515-8741
		label: "PHONE",
		re: /(?<![\p{L}\p{N}+./-])\(?0[1-9]\d{0,3}\)?(?:[ .-]?\d{2,5}){1,4}(?![\p{L}\p{N}]|[./-]\d)/gu,
		valid: (value) => digitCount(value) >= 9 && digitCount(value) <= 12,
	},
	{
		label: "CREDIT_CARD",
		re: /\b(?:\d[ -]?){13,19}\b/g,
	},
	{
		// IBAN: country code, check digits, then 11-30 capitals or digits, optionally grouped.
		label: "ACCOUNT_NUMBER",
		re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b/g,
	},
	{
		label: "ACCOUNT_NUMBER",
		re: /\bACCT-\d{6,18}\b/g,
	},
	{
		// A masked number's visible end: "carte ******829", "compte XXXX-1234".
		label: "ACCOUNT_NUMBER",
		re: /(?<![\p{L}\p{N}*•])(?:[*•]{3,}|[Xx]{4,})[ -]?\d{3,4}(?![\p{L}\p{N}])/gu,
	},
	{
		label: "ADDRESS",
		re: STREET_ADDRESS,
	},
	{
		// Number first, street type next: 167 rue Paradis, 22, Boulevard Haussmann, 302-1234 rue
		// Saint-Denis, then an optional unit, town, province and postal code.
		label: "ADDRESS",
		re: FR_ADDRESS,
	},
	{
		label: "ADDRESS",
		re: QC_STREET_WITHOUT_TYPE,
	},
	{
		// A Canadian postal code on its own: H3B 1A7
		label: "ADDRESS",
		re: new RegExp(
			String.raw`(?<![\p{L}\p{N}])${CA_POSTCODE}(?![\p{L}\p{N}])`,
			"gu",
		),
	},
	{
		// Street type first, number last: Rua da República 45, Ulitsa Tverskaya, 15, Jalan Sudirman No.45
		label: "ADDRESS",
		re: new RegExp(
			String.raw`(?<![\p{L}\p{N}])(?:Via|Viale|Piazza|Piazzale|Corso|Strada|Contrada|Vicolo|Vico|Borgo|Largo|Stretto|Canale|Rua|Avenida|Calle|Callejón|Paseo|Pasaje|Glorieta|Ronda|Cuesta|Alameda|Acceso|Cañada|Travesía|Carrer|Rue|Chemin|Ulitsa|ulica|ul\.|Aleja|al\.|Plac|Jalan|Jl\.|Jr\.|Sharia)\s+(?:(?:\p{Lu}[\p{L}'.-]*|d[aeo]s?|del|della|di|la|le|du|van|von)\s+){0,4}\p{Lu}[\p{L}'.-]*,?\s+(?:No\.?\s*)?\d{1,5}[A-Za-z]?(?![\p{L}\p{N}])(?:,?[ \t]+(?:${UNIT}|(?:Puerta|Piso|Piano|Interno|Scala)[ \t]+[A-Za-z0-9-]{1,6})(?![\p{L}\p{N}]))?`,
			"gu",
		),
	},
	{
		// Name first, street type, then a number that ends the phrase, or a unit:
		// Karl Johans gate 5, King Fahd Road, Bldg 27 (not "Constitution Avenue, 21 Air Force")
		label: "ADDRESS",
		re: new RegExp(
			String.raw`(?<![\p{L}\p{N}])(?:\p{Lu}[\p{L}'-]+[ \t]+){1,4}(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Lane|gate|gata|vei)(?:,?[ \t]+\d{1,3}[A-Za-z]?(?=[ \t]*(?:[,.;:)\]\n]|$))|,[ \t]*${UNIT}(?![\p{L}\p{N}]))`,
			"gu",
		),
	},
	{
		// No house number: a street-only type, then a town. Dillon Pathway, North Cindychester
		label: "ADDRESS",
		re: new RegExp(
			String.raw`(?<![\p{L}\p{N}])(?:\p{Lu}[\p{L}'-]+[ \t]+){1,3}(?:Street|Road|Avenue|Lane|Drive|Boulevard|Close|Crescent|Terrace|Pathway|Wynd)\b,[ \t]*${PLACE_WORDS}`,
			"gu",
		),
	},
	{
		// House 45, Road 8, Block C, Gulshan; Plot No. 34, Jor Bagh; H.No. 32 Kuruvilla Nagar, Bhimavaram
		label: "ADDRESS",
		re: new RegExp(
			String.raw`(?:\b(?:House|Plot|Villa|Building|Block)[ \t]+(?:No\.?[ \t]*)?\d{1,5}[A-Za-z]?|\bH\.[ \t]?No\.?[ \t]*\d{1,5}[A-Za-z]?,?)(?:,[ \t]*(?:(?:Road|Street|Lane|Block|Sector|Flat|Phase)[ \t]+[A-Za-z0-9-]+|${PLACE_WORDS}(?:[ \t]+\d{4,6}|[ \t]+\d{1,4}[A-Za-z]?)?)|(?<=\d)[ \t]+${PLACE_WORDS}){1,5}`,
			"gu",
		),
	},
	{
		// One-word street names, number after or before: Drottninggatan 16, 111 51 Stockholm;
		// Linkestr. 92; Lilo-Schönland-Allee 72; 0 Joeydreef, 8142 BS, Winterswijk; 75 Yulgok-ro
		label: "ADDRESS",
		re: ONE_WORD_STREET,
	},
	{
		label: "DATE",
		re: /\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b|\b\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\b|\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4}\b|\b\d{1,2}(?:er)?\s+(?:janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[ûu]t|septembre|octobre|novembre|d[ée]cembre)\s+\d{4}\b/giu,
	},
	{
		label: "IP_ADDRESS",
		re: /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g,
	},
	{
		label: "IP_ADDRESS",
		re: /(?<![\p{L}\p{N}:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\p{L}\p{N}:])/gu,
		valid: isIpv6,
	},
	{
		label: "ORG",
		re: SYNDICATE_ORG,
	},
	{
		label: "ORG",
		re: SUFFIXED_ORG,
	},
	{
		label: "ORG",
		re: CUED_ORG,
	},
	{
		label: "ORG",
		re: INVOICE_ORG,
	},
	{
		label: "ORG",
		re: TRADE_LED_ORG,
	},
	{
		label: "ORG",
		re: TRADE_TAILED_ORG,
	},
	{
		label: "PERSON",
		re: GREETED_NAME,
		valid: isPersonName,
	},
	{
		label: "PERSON",
		re: TITLED_NAME,
		valid: isPersonName,
	},
	{
		label: "PERSON",
		re: MENTIONED_NAME,
	},
	{
		label: "PERSON",
		re: INITIAL_NAME,
	},
	{
		label: "PERSON",
		re: SIGNED_NAME,
		valid: isPersonName,
	},
	{
		label: "PERSON",
		re: /(?:(?:[Mm]y name is|[Ii](?: am|'m)|[Cc]all me|[Tt]his is|[Cc]ontact(?:ed)?|[Ff]rom|[Bb]y|[Aa]uthor|[Ss]igned|[Rr]egards,?)\s+)([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){1,2})/g,
	},
];

// A cue ends at a non-letter, so "phone_number" and "account_number" count. French cues
// (téléphone, compte, NAS) sit beside the English ones.
const KEYED_FIELDS: KeyedField[] = [
	{
		label: "PHONE",
		cue: /\b(?:phones?|telephone|tel|mobile|cell(?:phone)?|fax|whatsapp|call|contact|reach|t[ée]l[ée]phone|t[ée]l|cellulaire|portable|t[ée]l[ée]copieur|joindre)(?!\p{L})/giu,
		minDigits: 7,
		maxDigits: 15,
		clause: true,
	},
	{
		label: "ACCOUNT_NUMBER",
		cue: /\b(?:account|acct|iban|compte|folio)(?!\p{L})/giu,
		minDigits: 5,
		maxDigits: 34,
	},
	{
		// Not bare "account": "account balance is 1234.56" is no identifier.
		label: "ACCOUNT_NUMBER",
		cue: /\b(?:account|acct|client|customer)\s*(?:number|num|no\.?|#|id)(?![a-z])|\b(?:num[ée]ro|no|n°)\s+de\s+(?:compte|client)(?!\p{L})/giu,
		minDigits: 5,
		maxDigits: 34,
		clause: true,
	},
	{
		label: "SSN",
		cue: /\b(?:ssns?|social\s+(?:security|insurance)|national\s+insurance|nino|assurance\s+sociale)(?!\p{L})/giu,
		minDigits: 6,
		maxDigits: 11,
		clause: true,
	},
	{
		label: "SSN",
		cue: /\b(?:SINs?|NAS)\b/g,
		minDigits: 9,
		maxDigits: 9,
	},
];
// What may sit between a cue and its value: "Account Number:", "SSN is", "| Phone |", "_number".
const CUE_FILLER =
	/(?:[\s"'*_|:#=()[\]>.,-]|(?:numbers?|num|nos?|n°|ids?|is|are|was|were|of|at|on|me|us|via|details?|num[ée]ros?|est|sont|au)(?![\p{L}\p{N}]))*/iuy;
const MAX_FILLER_CHARS = 40;
// Up to six words, then the word that hands over the value: "… for this loan is", "… support team at".
const CUE_CLAUSE =
	/(?:[\s,]+[\p{L}\p{N}'’-]+){1,6}?[\s,]*(?:(?:is|was|will\s+be|are|at|on)(?![\p{L}])|:)/iuy;
const VALUE_TOKEN = String.raw`[+(]?[\p{L}\p{N}()]*\p{N}[\p{L}\p{N}()]*`;
const KEYED_VALUE = new RegExp(`${VALUE_TOKEN}(?:[ .-]${VALUE_TOKEN})*`, "uy");
const LIST_SEPARATOR = /\s*(?:[,;&/]|\band\b|\bor\b)\s*/iy;
// "Solde du compte : 12 345,67 $" is an amount, not an account number.
const MONEY_AFTER = /(?:[.,]\d{1,2})?\s*(?:\$|€|£)/y;
const DATE_VALUE =
	/^(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4})$/;

export class RegexPiiDetector implements LocalPiiDetector {
	readonly name = "regex";

	detect(text: string): BrowserPiiSpan[] {
		// Cue-word values go first: on an equal span "NAS : 046 454 286" stays an SSN, not a phone.
		const spans = keyedSpans(text);

		for (const { label, re, valid } of PATTERNS) {
			re.lastIndex = 0;
			let match = re.exec(text);
			while (match !== null) {
				const matchedText = match[1] ?? match[0];
				const captureOffset = match[0].length - matchedText.length;
				const start = match.index + (match[1] ? captureOffset : 0);
				if (!valid || valid(matchedText)) {
					spans.push({ start, end: start + matchedText.length, label });
				}
				match = re.exec(text);
			}
		}
		// Last, so an address or organisation that ends on the same characters keeps its label.
		spans.push(...organisationNameSpans(text), ...placeNameSpans(text));

		return deduplicateSpans(spans);
	}
}

/** Values that follow a cue word; each item of a list ("a, b and c") is its own span. */
function keyedSpans(text: string): BrowserPiiSpan[] {
	const spans: BrowserPiiSpan[] = [];
	for (const { label, cue, minDigits, maxDigits, clause } of KEYED_FIELDS) {
		cue.lastIndex = 0;
		for (let match = cue.exec(text); match !== null; match = cue.exec(text)) {
			let position = afterFiller(text, cue.lastIndex);
			KEYED_VALUE.lastIndex = position;
			if (clause && (position < 0 || !KEYED_VALUE.test(text))) {
				CUE_CLAUSE.lastIndex = cue.lastIndex;
				position = CUE_CLAUSE.exec(text)
					? afterFiller(text, CUE_CLAUSE.lastIndex)
					: -1;
			}
			while (position >= 0) {
				KEYED_VALUE.lastIndex = position;
				const value = KEYED_VALUE.exec(text);
				if (!value) break;
				const digits = digitCount(value[0]);
				MONEY_AFTER.lastIndex = KEYED_VALUE.lastIndex;
				if (
					digits < minDigits ||
					digits > maxDigits ||
					DATE_VALUE.test(value[0]) ||
					MONEY_AFTER.test(text)
				)
					break;
				spans.push({
					start: value.index,
					end: value.index + value[0].length,
					label,
				});
				LIST_SEPARATOR.lastIndex = KEYED_VALUE.lastIndex;
				if (!LIST_SEPARATOR.exec(text)) break;
				position = LIST_SEPARATOR.lastIndex;
			}
		}
	}
	return spans;
}

/** Where a value may start after a cue or clause, or -1 when the filler runs too long. */
function afterFiller(text: string, from: number): number {
	CUE_FILLER.lastIndex = from;
	CUE_FILLER.exec(text);
	return CUE_FILLER.lastIndex - from > MAX_FILLER_CHARS
		? -1
		: CUE_FILLER.lastIndex;
}

function isIpv6(value: string): boolean {
	const halves = value.split("::");
	if (halves.length > 2) return false;
	const groups = halves.flatMap((half) => (half ? half.split(":") : []));
	if (!groups.every((group) => /^[0-9A-Fa-f]{1,4}$/.test(group))) return false;
	return halves.length === 2
		? groups.length >= 3 && groups.length <= 7
		: groups.length === 8;
}

function digitCount(value: string): number {
	return value.replace(/\D/g, "").length;
}

function lowerFirst(word: string): string {
	return word[0].toLowerCase() + word.slice(1);
}

export function deduplicateSpans(spans: BrowserPiiSpan[]): BrowserPiiSpan[] {
	return [...spans]
		.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start))
		.reduce<BrowserPiiSpan[]>((accepted, span) => {
			const last = accepted.at(-1);
			if (!last || span.start >= last.end) accepted.push(span);
			return accepted;
		}, []);
}
