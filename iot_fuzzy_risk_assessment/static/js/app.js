document.addEventListener("DOMContentLoaded", () => {
  const keys = ["vulnerability", "exposure", "impact", "threat"];
  const short = ["VUL", "EXP", "IMP", "THR"];
  const update = () => {
    const vals = keys.map(k => {
      const el = document.getElementById(k);
      if (!el) return 5;
      const value = Number(el.value);
      const out = document.getElementById(k + "Value");
      if (out) out.textContent = value.toFixed(1);
      const fill = el.parentElement.querySelector(".scale-bar i");
      if (fill) fill.style.width = (value * 10) + "%";
      return value;
    });
    const preview = document.getElementById("previewValues");
    if (preview) preview.textContent = vals.map((v,i) => `${short[i]} ${v.toFixed(1)}`).join("  ·  ");
  };
  keys.forEach(k => {
    const el = document.getElementById(k);
    if (el) el.addEventListener("input", update);
  });
  update();

  const assetSelect = document.getElementById("assetSelect");
  const customAsset = document.getElementById("customAsset");
  if (assetSelect && customAsset) {
    assetSelect.addEventListener("change", () => {
      if (assetSelect.value) customAsset.value = "";
    });
    customAsset.addEventListener("input", () => {
      if (customAsset.value.trim()) assetSelect.value = "";
    });
  }
});
