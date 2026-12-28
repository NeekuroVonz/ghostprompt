// Saves the app's real interface for every recorded backend state, as ui.json. Usage: node shots.mjs states.json
import { readFile, writeFile } from "node:fs/promises";
import { open } from "./browser.mjs";

const states = JSON.parse(await readFile(process.argv[2], "utf8"));
const tagged = (tag) => states.filter((s) => s.tag === tag);
const { page, problems, url, close } = await open({ width: 1440, height: 860 });

// The backend was recorded on a Mac without its certificate; the film shows the installed Windows app.
const patch = (s, more = {}) => ({ ...s, apps: [], snapshot: { ...s.snapshot, os: "windows", caTrusted: true, ...more } });
const [off, on] = [tagged("off")[0], tagged("on")[0]];
await page.addInitScript((s) => (window.state = s), patch(off));
await page.goto(`${url}/ui/`);
await page.waitForSelector("main");

const shots = {};
async function take(name, state) {
  await page.evaluate((s) => window.show(s), state);
  await page.waitForTimeout(110);
  const shot = await page.evaluate(() => ({
    html: document.getElementById("root").innerHTML,
    scroll: [...document.querySelectorAll("pre")].map((p) => p.scrollTop),
  }));
  (shots[name] ??= []).push({ ms: state.ms, ...shot });
}
await take("off", patch(off));
for (const s of tagged("leak")) await take("leak", patch(s));
await take("on", patch(on));
for (const s of tagged("safe")) await take("safe", patch(s));
await take("alert", patch(tagged("alert")[0]));
// The steps, on a fresh installation.
await page.reload();
await page.waitForSelector("main");
await take("ca", patch(off, { caTrusted: false }));
await take("trusted", patch(off));
await take("ready", patch({ ...on, record: null }, { records: [], alerts: [], leakedBytes: 0, requestsInspected: 0, injectionsDetected: 0 }));

await writeFile(new URL("./ui.json", import.meta.url), JSON.stringify(shots));
await close();
console.log(Object.entries(shots).map(([k, v]) => `${k} ${v.length}`).join(", "), problems);
