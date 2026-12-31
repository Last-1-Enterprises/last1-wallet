import qrcode from "qrcode-generator";

const $ = (id) => document.getElementById(id);
const ask = (message) => chrome.runtime.sendMessage(message);

function drawQr(text) {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  // createSvgTag builds markup from module counts only; the link is not inserted as HTML.
  const box = $("qr");
  box.textContent = "";
  box.insertAdjacentHTML("beforeend", qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true }));
}

function fail(message) {
  $("error").textContent = message || "Something went wrong. Try again.";
}

async function waitForPhone() {
  for (;;) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    const result = await ask({ action: "checkPairing" });
    if (!result.ok) return fail(result.message);
    if (result.state === "paired") {
      $("scan").hidden = true;
      $("done").hidden = false;
      $("account").textContent = result.account || "your Last1 ID";
      return;
    }
    if (result.state === "expired" || result.state === "none") {
      $("scan").hidden = true;
      $("start").hidden = false;
      return fail("The code ran out. Show a new one.");
    }
  }
}

// Browsers built on Chrome name themselves here, next to "Chromium" and a made-up brand.
const { brands = [], platform } = navigator.userAgentData || {};
const brand = brands.map((b) => b.brand).find((name) => name !== "Chromium" && !/not.*brand/i.test(name));
const browser = brand?.replace("Google ", "") || "Chrome";
$("name").value = platform ? `${browser} on ${platform}` : browser;

$("go").addEventListener("click", async () => {
  $("error").textContent = "";
  $("go").disabled = true;
  try {
    const result = await ask({ action: "startPairing", name: $("name").value });
    if (!result.ok) return fail(result.message);
    drawQr(result.link);
    $("start").hidden = true;
    $("scan").hidden = false;
    await waitForPhone();
  } catch (error) {
    fail(error.message);
  } finally {
    $("go").disabled = false;
  }
});
