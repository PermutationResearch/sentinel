import { NameList } from "./name-list.js";
import type { BrowserPiiSpan } from "./types.js";

/**
 * Built-in organisation names: banks, telecoms, utilities, government bodies, couriers,
 * retailers, insurers and airlines that Canadian business email deals with, in French and
 * English. Written for this package (no external list). Product, software and platform names
 * ("QuickBooks", "Interac", "Instagram", "Google") are left out on purpose: they are not
 * counterparties, and the VeilStream labelling rules do not count them as organisations.
 * "UPS" (in building email, a backup power supply) and a bare "TD" (an HTML table cell) are left
 * out too.
 */
export const ORGANISATION_NAMES: readonly string[] = [
	// Banks and investment firms
	"Desjardins", "Banque Desjardins", "Caisse Desjardins", "RBC", "Banque Royale", "Royal Bank",
	"Banque TD", "TD Bank", "BMO", "Banque de Montréal", "Bank of Montreal", "Scotiabank",
	"Banque Scotia", "CIBC", "Banque Nationale", "National Bank", "Banque Laurentienne",
	"Laurentian Bank", "HSBC", "Tangerine", "Simplii", "EQ Bank", "Wealthsimple", "Questrade",
	// Telecoms
	"Bell", "Bell Canada", "Bell Média", "TELUS", "TELUS Mobilité", "Rogers", "Vidéotron", "Fido",
	"Koodo", "Virgin Plus", "Freedom Mobile", "Cogeco", "Ebox",
	// Utilities
	"Hydro-Québec", "Hydro Quebec", "Énergir", "Hydro One",
	// Government bodies
	"Revenu Québec", "Revenu Canada", "Agence du revenu du Canada", "Canada Revenue Agency",
	"Service Canada", "Services Québec", "SAAQ", "RAMQ", "CNESST", "Retraite Québec",
	// Couriers
	"Postes Canada", "Canada Post", "Purolator", "FedEx", "DHL", "Intelcom",
	// Retailers and restaurants
	"Home Depot", "RONA", "Réno-Dépôt", "BMR", "Canadian Tire", "IKEA", "Costco", "Walmart",
	"Amazon", "Best Buy", "Staples", "Bureau en Gros", "IGA", "Maxi", "Provigo", "Loblaws",
	"Super C", "Jean Coutu", "Pharmaprix", "Shoppers Drug Mart", "Uniprix", "Familiprix",
	"Dollarama", "Simons", "La Baie", "SAQ", "La Vie en Rose", "Sephora", "Couche-Tard",
	"Tim Hortons", "Starbucks", "McDonald's",
	// Device makers
	"Seagate", "Dell", "Lenovo", "Samsung",
	// Transport
	"Air Canada", "WestJet", "Air Transat", "VIA Rail", "STM",
	// Insurers and co-operatives
	"Intact", "Intact Assurance", "Beneva", "La Capitale", "SSQ", "Industrielle Alliance",
	"Sun Life", "Manuvie", "Manulife", "Belairdirect", "Promutuel", "Aviva", "Wawanesa", "Sollio",
];

const ORGANISATIONS = new NameList(ORGANISATION_NAMES, "ORG");

/** Organisation names from the built-in list, as ORG spans (matching rules: `NameList`). */
export function organisationNameSpans(text: string): BrowserPiiSpan[] {
	return ORGANISATIONS.spans(text);
}
