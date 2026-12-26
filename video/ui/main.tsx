// Renders the app's real interface from recorded backend states, so that shots.mjs can save each one.
import "@fontsource-variable/geist";
import "@fontsource-variable/jetbrains-mono";
import { createRoot } from "react-dom/client";
import App from "../../src/App";
import "../app.css";

createRoot(document.getElementById("root")!).render(<App />);
