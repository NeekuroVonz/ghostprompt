// Saves the app's interface for every recorded backend state. Usage: node shots.mjs states.json
import { readFile, writeFile } from "node:fs/promises";
import { open } from "./browser.mjs";

const states = JSON.parse(await readFile(process.argv[2], "utf8"));
const start = states[0].ms;
const first = states[0].snapshot;
const { page, problems, url, close } = await open({ width: 1440, height: 860 });
// The states were recorded on a Mac; the app itself is a Windows app.
const windows = (s) => ({ ...s, snapshot: { ...s.snapshot, windows: true } });
await page.addInitScript((s) => (window.state = s), windows(states[0]));
await page.goto(`${url}/ui/`);
await page.waitForSelector("main");
const shots = [];
for (const s of states) {
  await page.evaluate((s) => window.show(s), windows(s));
  await page.waitForTimeout(110);
  shots.push(
    await page.evaluate(
      (ms) => ({
        ms,
        html: document.getElementById("root").innerHTML,
        scroll: [...document.querySelectorAll("pre")].map((p) => p.scrollTop),
        alert: !!document.querySelector("main") && !!document.querySelector('[role="alert"]'),
      }),
      s.ms - start,
    ),
  );
}
await page.screenshot({ path: process.argv[3] ?? "ui-last.png" });
await writeFile(new URL("./ui.json", import.meta.url), JSON.stringify(shots));
await close();
console.log(shots.length, "states,", new Set(shots.map((s) => s.html)).size, "different, alert from", shots.findIndex((s) => s.alert), first.port, problems);
