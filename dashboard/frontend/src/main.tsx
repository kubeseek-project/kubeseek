import {StrictMode} from "react";
import {createRoot} from "react-dom/client";
import {App} from "@/app";
import {applyTheme, savedTheme} from "@/lib/theme";
// Style sheets, in cascade order.
import "@/styles/globals.css";
import "@/styles/posture.css";
import "@/styles/attack-graph.css";
import "@/styles/asset-details.css";
import "@/styles/console-refresh.css";
import "@/styles/theme-dark.css";
import "@/styles/theme-light.css";
import "@/styles/typography.css";
import "@/styles/navigation.css";
import "@/styles/kubeseek.css";
import "@/styles/theme.css";
import "@/styles/checks.css";
import "@/styles/overview.css";

applyTheme(savedTheme());

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
