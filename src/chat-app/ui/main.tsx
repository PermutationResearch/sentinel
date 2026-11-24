import { createRoot } from "react-dom/client";
import { App } from "./App";
import { readConfig } from "./lib/config";

const root = document.getElementById("app");
if (root) createRoot(root).render(<App config={readConfig(root)} />);
