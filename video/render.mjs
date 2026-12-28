// Renders frames of the film.
//   node render.mjs stills <folder> 1.5,4,7.25      one PNG per time
//   node render.mjs film <out.mp4> [from] [to]      silent video, 60 fps, several browsers at once
// Every frame is made twice: film.js draws the screen, then camera.js films it.
import { spawn } from "node:child_process";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { open } from "./browser.mjs";

const [mode, out, a, b] = process.argv.slice(2);
const FPS = 60;
const size = { width: 1920, height: 1080 };

async function film() {
  const tab = await open(size);
  await tab.page.goto(tab.url + "/");
  await tab.page.waitForFunction(() => window.renderAt);
  const camera = await tab.page.context().browser().newPage({ viewport: size });
  camera.on("pageerror", (e) => tab.problems.push(String(e)));
  await camera.goto(tab.url + "/camera.html");
  await camera.waitForFunction(() => window.ready);
  const [clean, final] = await Promise.all([tab.page, camera].map((p) => p.context().newCDPSession(p)));
  const shoot = (cdp, options) => cdp.send("Page.captureScreenshot", { optimizeForSpeed: true, ...options }).then((r) => r.data);
  tab.frame = async (t, options) => {
    await tab.page.evaluate((t) => window.renderAt(t), t);
    const screen = await shoot(clean, { format: "jpeg", quality: 95 });
    await camera.evaluate(([screen, t]) => window.develop(screen, t), [screen, t]);
    return Buffer.from(await shoot(final, options), "base64");
  };
  return tab;
}

if (mode === "stills") {
  await mkdir(out, { recursive: true });
  const times = a.split(",").map(Number);
  await Promise.all(
    [0, 1, 2].map(async (w) => {
      const tab = await film();
      for (const [i, t] of times.entries()) if (i % 3 === w) await writeFile(`${out}/${String(i).padStart(3, "0")}.png`, await tab.frame(t, { format: "png" }));
      await tab.close();
      if (tab.problems.length) console.log("problems:", tab.problems);
    }),
  );
} else {
  const from = Math.round(Number(a ?? 0) * FPS);
  const probe = await film();
  const to = Math.round(Number(b ?? (await probe.page.evaluate(() => window.duration))) * FPS);
  await probe.close();
  const workers = 6;
  const chunk = Math.ceil((to - from) / workers);
  const parts = await Promise.all(
    Array.from({ length: workers }, async (_, w) => {
      const [start, end] = [from + w * chunk, Math.min(to, from + (w + 1) * chunk)];
      const path = `${out}.part${w}.mp4`;
      const ffmpeg = spawn("ffmpeg", ["-y", "-v", "error", "-f", "image2pipe", "-framerate", FPS, "-c:v", "mjpeg", "-i", "-", "-vf", "scale=in_range=pc:in_color_matrix=bt601:out_range=tv:out_color_matrix=bt709,format=yuv420p", "-c:v", "libx264", "-preset", "medium", "-crf", "14", "-colorspace", "bt709", "-color_primaries", "bt709", "-color_trc", "bt709", path], { stdio: ["pipe", "inherit", "inherit"] });
      const done = new Promise((ok, fail) => ffmpeg.on("close", (code) => (code ? fail(new Error(`ffmpeg ${code}`)) : ok())));
      const tab = await film();
      for (let f = start; f < end; f++) {
        if (!ffmpeg.stdin.write(await tab.frame(f / FPS, { format: "jpeg", quality: 97 }))) await new Promise((ok) => ffmpeg.stdin.once("drain", ok));
      }
      ffmpeg.stdin.end();
      await done;
      await tab.close();
      if (tab.problems.length) throw new Error(tab.problems.join("\n"));
      return path;
    }),
  );
  await writeFile(`${out}.txt`, parts.map((p) => `file '${p}'`).join("\n"));
  await new Promise((ok, fail) => spawn("ffmpeg", ["-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", `${out}.txt`, "-c", "copy", out], { stdio: "inherit" }).on("close", (c) => (c ? fail(c) : ok())));
  await Promise.all([...parts, `${out}.txt`].map((p) => rm(p)));
  console.log(`${to - from} frames`);
}
