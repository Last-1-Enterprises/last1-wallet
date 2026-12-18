const $ = (id) => document.getElementById(id);
const ask = (message) => chrome.runtime.sendMessage(message);

async function show() {
  const status = await ask({ action: "status" });
  $("paired").hidden = !status.paired;
  $("unpaired").hidden = status.paired;
  $("account").textContent = status.account || "your Last1 ID";
}

$("pair").addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("pair.html") });
  window.close();
});

$("unpair").addEventListener("click", async () => {
  $("error").textContent = "";
  const result = await ask({ action: "unpair" });
  if (!result.ok) $("error").textContent = result.message;
  await show();
});

show().catch((error) => { $("error").textContent = error.message; });
