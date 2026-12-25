import { lazy, Suspense } from "react";
import { HashRouter, Route, Routes } from "react-router-dom";

import { Layout } from "./components/Layout";
import { EmptyState, Loading, TextLink } from "./components/ui";
import { FindingDetailPage } from "./pages/FindingDetail";
import { HistoryPage } from "./pages/History";
import { NewScanPage } from "./pages/NewScan";
import { RuleDetailPage, RulesPage } from "./pages/Rules";
import { ScanResultsPage } from "./pages/ScanResults";
import { SettingsPage } from "./pages/Settings";

// Charts (Recharts) are only needed on the overview: load that page on demand.
const OverviewPage = lazy(() => import("./pages/Overview").then((m) => ({ default: m.OverviewPage })));

export function AppRoutes() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Suspense fallback={<Loading />}><OverviewPage /></Suspense>} />
        <Route path="/scan" element={<NewScanPage />} />
        <Route path="/scans/:scanId" element={<ScanResultsPage />} />
        <Route path="/scans/:scanId/findings/:findingId" element={<FindingDetailPage />} />
        <Route path="/history" element={<HistoryPage />} />
        <Route path="/rules" element={<RulesPage />} />
        <Route path="/rules/:ruleId" element={<RuleDetailPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route
          path="*"
          element={
            <EmptyState title="Page not found">
              <TextLink to="/">Back to the overview</TextLink>
            </EmptyState>
          }
        />
      </Routes>
    </Layout>
  );
}

// Hash routing: the server only ever serves index.html at "/", so no route fallback is needed.
export function App() {
  return (
    <HashRouter>
      <AppRoutes />
    </HashRouter>
  );
}
