// Renders frames of the film.
//   node render.mjs stills <folder> 1.5,4,7.25      one PNG per time
//   node render.mjs film <out.mp4> [from] [to]      silent video, 60 fps, several browsers at once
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
  return tab;
}

if (mode === "stills") {
  await mkdir(out, { recursive: true });
  const { page, problems, close } = await film();
  for (const [i, t] of a.split(",").map(Number).entries()) {
    await page.evaluate((t) => window.renderAt(t), t);
    await page.screenshot({ path: `${out}/${String(i).padStart(3, "0")}.png` });
  }
  await close();
  console.log("problems:", problems);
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
      const ffmpeg = spawn("ffmpeg", ["-y", "-v", "error", "-f", "image2pipe", "-framerate", FPS, "-c:v", "mjpeg", "-i", "-", "-vf", "scale=in_range=pc:in_color_matrix=bt601:out_range=tv:out_color_matrix=bt709,format=yuv420p", "-c:v", "libx264", "-preset", "medium", "-crf", "15", "-colorspace", "bt709", "-color_primaries", "bt709", "-color_trc", "bt709", path], { stdio: ["pipe", "inherit", "inherit"] });
      const done = new Promise((ok, fail) => ffmpeg.on("close", (code) => (code ? fail(new Error(`ffmpeg ${code}`)) : ok())));
      const { page, problems, close } = await film();
      const cdp = await page.context().newCDPSession(page);
      for (let f = start; f < end; f++) {
        await page.evaluate((t) => window.renderAt(t), f / FPS);
        const { data } = await cdp.send("Page.captureScreenshot", { format: "jpeg", quality: 97, optimizeForSpeed: true });
        if (!ffmpeg.stdin.write(Buffer.from(data, "base64"))) await new Promise((ok) => ffmpeg.stdin.once("drain", ok));
      }
      ffmpeg.stdin.end();
      await done;
      await close();
      if (problems.length) throw new Error(problems.join("\n"));
      return path;
    }),
  );
  await writeFile(`${out}.txt`, parts.map((p) => `file '${p}'`).join("\n"));
  await new Promise((ok, fail) => spawn("ffmpeg", ["-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", `${out}.txt`, "-c", "copy", out], { stdio: "inherit" }).on("close", (c) => (c ? fail(c) : ok())));
  await Promise.all([...parts, `${out}.txt`].map((p) => rm(p)));
  console.log(`${to - from} frames`);
}
