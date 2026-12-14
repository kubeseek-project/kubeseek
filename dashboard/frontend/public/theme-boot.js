// Applies the saved theme before the first paint, so the loading splash and
// the app open in the theme the user chose (same key as src/lib/theme.ts).
try {
  var theme = window.localStorage.getItem("kubeseek.theme") === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
} catch (e) {
  // dark, the default
}
