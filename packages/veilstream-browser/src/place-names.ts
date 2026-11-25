import { NameList } from "./name-list.js";
import type { BrowserPiiSpan } from "./types.js";

/**
 * Built-in place names: Québec municipalities, regions and neighbourhoods, Canadian provinces
 * and cities, countries, US states and large cities, in French and English. Written for this
 * package (no external list). Names that are also everyday words ("Nice", "Price", "Gore",
 * "Pontiac", "Plateau" alone) are left out on purpose.
 */
export const PLACE_NAMES: readonly string[] = [
	// Provinces and territories
	"Québec", "Ontario", "Colombie-Britannique", "British Columbia", "Alberta", "Saskatchewan",
	"Manitoba", "Nouveau-Brunswick", "New Brunswick", "Nouvelle-Écosse", "Nova Scotia",
	"Île-du-Prince-Édouard", "Prince Edward Island", "Terre-Neuve-et-Labrador", "Terre-Neuve",
	"Newfoundland and Labrador", "Newfoundland", "Labrador", "Yukon", "Nunavut",
	"Territoires du Nord-Ouest", "Northwest Territories",
	// Québec regions
	"Montérégie", "Laurentides", "Basses-Laurentides", "Lanaudière", "Estrie", "Cantons-de-l'Est",
	"Eastern Townships", "Mauricie", "Outaouais", "Abitibi", "Abitibi-Témiscamingue",
	"Témiscamingue", "Saguenay–Lac-Saint-Jean", "Lac-Saint-Jean", "Bas-Saint-Laurent", "Gaspésie",
	"Côte-Nord", "Haute-Côte-Nord", "Nord-du-Québec", "Chaudière-Appalaches", "Centre-du-Québec",
	"Capitale-Nationale", "Charlevoix", "Beauce", "Rive-Sud", "Rive-Nord", "South Shore",
	"North Shore", "Îles-de-la-Madeleine", "Vaudreuil-Soulanges", "Kamouraska", "Témiscouata",
	"Bois-Francs", "Haute-Yamaska", "Haut-Richelieu", "Vallée-du-Richelieu", "Portneuf",
	// Montréal and its island
	"Montréal", "Montréal-Nord", "Montréal-Est", "Montréal-Ouest", "Westmount", "Mont-Royal",
	"Ville Mont-Royal", "Town of Mount Royal", "Outremont", "Saint-Léonard", "Anjou",
	"Rivière-des-Prairies", "Pointe-aux-Trembles", "Hochelaga", "Hochelaga-Maisonneuve",
	"Maisonneuve", "Rosemont", "Rosemont–La Petite-Patrie", "Petite-Patrie", "La Petite-Patrie",
	"Villeray", "Saint-Michel", "Parc-Extension", "Ahuntsic", "Ahuntsic-Cartierville",
	"Cartierville", "Saint-Laurent", "Plateau-Mont-Royal", "Le Plateau", "Mile End", "Mile-Ex",
	"Griffintown", "Saint-Henri", "Pointe-Saint-Charles", "Verdun", "LaSalle", "Lachine",
	"Île-des-Sœurs", "Nuns' Island", "Côte-des-Neiges", "Notre-Dame-de-Grâce", "NDG", "Ville-Marie",
	"Vieux-Montréal", "Old Montreal", "Centre-Sud", "Sud-Ouest", "Le Sud-Ouest", "Mercier",
	"Mercier–Hochelaga-Maisonneuve", "Côte-Saint-Luc", "Hampstead", "Dorval", "Pointe-Claire",
	"Kirkland", "Beaconsfield", "Baie-D'Urfé", "Sainte-Anne-de-Bellevue", "Senneville",
	"Dollard-des-Ormeaux", "Pierrefonds", "Pierrefonds-Roxboro", "Roxboro", "L'Île-Bizard",
	"Île-Bizard", "Grand Montréal", "Greater Montreal", "West Island", "Ouest-de-l'Île", "DDO",
	// Laval
	"Laval", "Chomedey", "Sainte-Rose", "Vimont", "Auteuil", "Fabreville", "Laval-des-Rapides",
	"Pont-Viau", "Duvernay", "Sainte-Dorothée", "Laval-Ouest", "Saint-Vincent-de-Paul",
	// Longueuil and the South Shore
	"Longueuil", "Vieux-Longueuil", "Greenfield Park", "Saint-Hubert", "LeMoyne", "Brossard",
	"Saint-Lambert", "Boucherville", "Saint-Bruno", "Saint-Bruno-de-Montarville", "Sainte-Julie",
	"Varennes", "Verchères", "Contrecœur", "Sorel-Tracy", "Sorel", "Saint-Ours", "Beloeil",
	"Belœil", "McMasterville", "Otterburn Park", "Mont-Saint-Hilaire", "Saint-Basile-le-Grand",
	"Chambly", "Carignan", "Saint-Jean-sur-Richelieu", "Iberville", "Saint-Hyacinthe",
	"Acton Vale", "Granby", "Bromont", "Cowansville", "Farnham", "Saint-Césaire", "Marieville",
	"Rougemont", "Napierville", "Saint-Rémi", "Châteauguay", "Léry", "Beauharnois",
	"Salaberry-de-Valleyfield", "Valleyfield", "Huntingdon", "Ormstown", "Sainte-Martine",
	"Saint-Constant", "Delson", "Candiac", "La Prairie", "Saint-Philippe", "Sainte-Catherine",
	"Kahnawake", "Vaudreuil-Dorion", "Vaudreuil", "Pincourt", "L'Île-Perrot", "Île-Perrot",
	"Notre-Dame-de-l'Île-Perrot", "Hudson", "Rigaud", "Saint-Lazare", "Les Cèdres",
	"Coteau-du-Lac", "Saint-Zotique", "Les Coteaux", "Saint-Mathieu-de-Beloeil", "Saint-Amable",
	"Sainte-Madeleine", "Saint-Denis-sur-Richelieu", "Saint-Charles-sur-Richelieu",
	"Saint-Marc-sur-Richelieu", "Saint-Antoine-sur-Richelieu", "Calixa-Lavallée", "Sainte-Angèle-de-Monnoir",
	// Laurentides and Lanaudière
	"Saint-Jérôme", "Mirabel", "Blainville", "Boisbriand", "Sainte-Thérèse", "Rosemère", "Lorraine",
	"Bois-des-Filion", "Terrebonne", "Mascouche", "Lachenaie", "La Plaine", "Repentigny",
	"Le Gardeur", "Charlemagne", "L'Assomption", "L'Épiphanie", "Lavaltrie", "Joliette",
	"Saint-Charles-Borromée", "Rawdon", "Saint-Lin–Laurentides", "Sainte-Julienne",
	"Saint-Eustache", "Deux-Montagnes", "Sainte-Marthe-sur-le-Lac", "Pointe-Calumet",
	"Saint-Joseph-du-Lac", "Oka", "Saint-Colomban", "Prévost", "Sainte-Anne-des-Plaines",
	"Sainte-Sophie", "Saint-Hippolyte", "Saint-Sauveur", "Sainte-Adèle", "Val-David", "Val-Morin",
	"Sainte-Agathe-des-Monts", "Sainte-Agathe", "Mont-Tremblant", "Saint-Donat", "Lachute",
	"Brownsburg-Chatham", "Mont-Laurier", "Rivière-Rouge", "Berthierville", "Saint-Gabriel",
	// Québec City area and Chaudière-Appalaches
	"Sainte-Foy", "Sillery", "Charlesbourg", "Beauport", "Limoilou", "Lebourgneuf", "Cap-Rouge",
	"Val-Bélair", "Loretteville", "L'Ancienne-Lorette", "Saint-Augustin-de-Desmaures",
	"Lac-Beauport", "Stoneham", "Boischatel", "Wendake", "Vieux-Québec", "Saint-Roch",
	"Lévis", "Saint-Nicolas", "Saint-Romuald", "Charny", "Château-Richer", "Beaupré",
	"Sainte-Anne-de-Beaupré", "Île d'Orléans", "Île-d'Orléans", "Donnacona", "Saint-Raymond",
	"Pont-Rouge", "Shannon", "Valcartier", "Sainte-Catherine-de-la-Jacques-Cartier",
	"Saint-Georges", "Sainte-Marie", "Saint-Joseph-de-Beauce", "Thetford Mines", "Montmagny",
	"L'Islet", "La Pocatière", "Baie-Saint-Paul", "La Malbaie", "Clermont",
	// Estrie, Mauricie, Centre-du-Québec
	"Sherbrooke", "Magog", "Orford", "North Hatley", "Lennoxville", "Coaticook", "Compton",
	"Lac-Mégantic", "East Angus", "Windsor", "Val-des-Sources", "Asbestos", "Richmond",
	"Stanstead", "Rock Forest", "Fleurimont", "Sutton", "Lac-Brome", "Knowlton", "Trois-Rivières",
	"Cap-de-la-Madeleine", "Shawinigan", "Grand-Mère", "La Tuque", "Louiseville", "Drummondville",
	"Victoriaville", "Bécancour", "Nicolet", "Plessisville", "Princeville", "Arthabaska",
	// Outaouais
	"Gatineau", "Hull", "Aylmer", "Buckingham", "Masson-Angers", "Chelsea", "Cantley",
	"Val-des-Monts", "Wakefield", "Shawville", "Thurso", "Papineauville", "Montebello", "Maniwaki",
	// Saguenay, eastern and northern Québec
	"Saguenay", "Chicoutimi", "Jonquière", "La Baie", "Alma", "Roberval", "Dolbeau-Mistassini",
	"Saint-Félicien", "Rimouski", "Rivière-du-Loup", "Matane", "Amqui", "Mont-Joli",
	"Trois-Pistoles", "Gaspé", "Percé", "Carleton-sur-Mer", "New Richmond", "Chandler",
	"Sainte-Anne-des-Monts", "Baie-Comeau", "Sept-Îles", "Port-Cartier", "Forestville",
	"Havre-Saint-Pierre", "Tadoussac", "Fermont", "Rouyn-Noranda", "Val-d'Or", "Amos", "La Sarre",
	"Chibougamau", "Chapais", "Matagami", "Kuujjuaq", "Radisson",
	// Other Canadian cities
	"Toronto", "Ottawa", "Vancouver", "Calgary", "Edmonton", "Winnipeg", "Halifax", "Regina",
	"Saskatoon", "Victoria", "Hamilton", "Kitchener", "Waterloo", "London", "Mississauga",
	"Brampton", "Markham", "Vaughan", "Oakville", "Burlington", "Kingston", "Cornwall",
	"Hawkesbury", "Sudbury", "Thunder Bay", "Moncton", "Fredericton", "Saint John", "St. John's",
	"Charlottetown", "Whitehorse", "Yellowknife", "Iqaluit", "Kelowna", "Surrey", "Burnaby",
	"Niagara Falls", "Barrie", "Guelph", "Oshawa", "Edmundston", "Bathurst", "Dieppe",
	// Countries
	"Canada", "États-Unis", "United States", "USA", "France", "Belgique", "Belgium", "Suisse",
	"Switzerland", "Allemagne", "Germany", "Espagne", "Spain", "Italie", "Italy", "Portugal",
	"Royaume-Uni", "United Kingdom", "Angleterre", "England", "Écosse", "Scotland", "Irlande",
	"Ireland", "Pays-Bas", "Netherlands", "Luxembourg", "Autriche", "Austria", "Suède", "Sweden",
	"Norvège", "Norway", "Danemark", "Denmark", "Finlande", "Finland", "Pologne", "Poland", "Grèce",
	"Greece", "Turquie", "Roumanie", "Romania", "Ukraine", "Russie", "Russia", "Mexique", "Mexico",
	"Brésil", "Brazil", "Argentine", "Argentina", "Chili", "Chile", "Colombie", "Colombia", "Pérou",
	"Peru", "Haïti", "Haiti", "Cuba", "République dominicaine", "Dominican Republic", "Jamaïque",
	"Jamaica", "Costa Rica", "Guatemala", "Maroc", "Morocco", "Algérie", "Algeria", "Tunisie",
	"Tunisia", "Sénégal", "Senegal", "Côte d'Ivoire", "Cameroun", "Cameroon", "Liban", "Lebanon",
	"Égypte", "Egypt", "Israël", "Israel", "Iran", "Chine", "China", "Japon", "Japan", "Inde",
	"India", "Vietnam", "Viêt Nam", "Philippines", "Corée du Sud", "South Korea", "Australie",
	"Australia", "Nouvelle-Zélande", "New Zealand", "Singapour", "Singapore", "Taïwan", "Taiwan", "Thaïlande",
	"Thailand", "Indonésie", "Indonesia", "Malaisie", "Malaysia", "Pakistan", "Bangladesh", "Sri Lanka",
	"Afrique du Sud", "South Africa", "Nigeria", "Kenya", "Mali", "Burkina Faso", "Guinée", "Bénin", "Togo",
	"Congo", "Rwanda", "Madagascar", "Arabie saoudite", "Saudi Arabia", "Émirats arabes unis",
	"United Arab Emirates", "Qatar", "Syrie", "Syria", "Irak", "Iraq", "Jordanie", "Arménie", "Armenia",
	"Hongrie", "Hungary", "République tchèque", "Czech Republic", "Croatie", "Croatia", "Islande", "Iceland",
	"Venezuela", "Équateur", "Ecuador", "Bolivie", "Bolivia", "Uruguay", "Paraguay", "Panama", "Honduras",
	"Nicaragua", "El Salvador", "Bahamas", "Barbade", "Barbados", "Martinique", "Guadeloupe",
	"Saint-Pierre-et-Miquelon",
	// US states
	"Floride", "Florida", "Californie", "California", "New York", "Texas", "Vermont", "Maine",
	"Massachusetts", "New Hampshire", "Connecticut", "New Jersey", "Pennsylvanie", "Pennsylvania",
	"Arizona", "Nevada", "Caroline du Nord", "North Carolina", "Caroline du Sud", "South Carolina",
	"Michigan", "Ohio", "Illinois", "Colorado", "Louisiane", "Louisiana",
	// Large cities abroad
	"Boston", "Miami", "Chicago", "Los Angeles", "San Francisco", "Plattsburgh", "Fort Lauderdale",
	"Orlando", "Las Vegas", "Seattle", "Philadelphia", "Atlanta", "Dallas", "Houston", "Denver",
	"Paris", "Lyon", "Marseille", "Bordeaux", "Toulouse", "Nantes", "Lille", "Strasbourg",
	"Bruxelles", "Brussels", "Genève", "Geneva", "Lausanne", "Zurich", "Londres", "Madrid",
	"Barcelone", "Barcelona", "Lisbonne", "Lisbon", "Rome", "Milan", "Berlin", "Munich",
	"Amsterdam", "Dublin", "Casablanca", "Rabat", "Alger", "Tunis", "Dakar", "Abidjan", "Beyrouth",
	"Beirut", "Port-au-Prince", "Cancún", "Punta Cana", "Tokyo", "Pékin", "Beijing", "Shanghai",
	"Hong Kong", "Dubaï", "Mumbai",
];

const PLACES = new NameList(PLACE_NAMES, "LOCATION");

/** Place names from the built-in list, as LOCATION spans (matching rules: `NameList`). */
export function placeNameSpans(text: string): BrowserPiiSpan[] {
	return PLACES.spans(text);
}
