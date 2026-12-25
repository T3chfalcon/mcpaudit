import { HashRouter, Navigate, Route, Routes, useParams } from "react-router-dom";

import { Layout } from "./components/Layout";
import { EmptyState, TextLink } from "./components/ui";
import { AssessmentPage } from "./pages/Assessment";
import { AssessmentsPage } from "./pages/Assessments";
import { ComparePage } from "./pages/Compare";
import { FindingDetailPage } from "./pages/FindingDetail";
import { FindingsPage } from "./pages/Findings";
import { NewAssessmentPage } from "./pages/NewAssessment";
import { OverviewPage } from "./pages/Overview";
import { ReportsPage } from "./pages/Reports";
import { RulesPage } from "./pages/Rules";
import { SettingsPage } from "./pages/Settings";

// Paths from the first dashboard version keep working.
function LegacyScan() {
  const { scanId = "", findingId } = useParams();
  const base = `/assessments/${encodeURIComponent(scanId)}`;
  return <Navigate replace to={findingId ? `${base}/findings/${encodeURIComponent(findingId)}` : base} />;
}

export function AppRoutes() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/new" element={<NewAssessmentPage />} />
        <Route path="/assessments" element={<AssessmentsPage />} />
        <Route path="/assessments/:scanId" element={<AssessmentPage />} />
        <Route path="/assessments/:scanId/findings/:findingId" element={<FindingDetailPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/compare" element={<ComparePage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/rules" element={<RulesPage />} />
        <Route path="/rules/:ruleId" element={<RulesPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/scan" element={<Navigate replace to="/new" />} />
        <Route path="/history" element={<Navigate replace to="/assessments" />} />
        <Route path="/scans/:scanId" element={<LegacyScan />} />
        <Route path="/scans/:scanId/findings/:findingId" element={<LegacyScan />} />
        <Route
          path="*"
          element={
            <EmptyState title="Page not found" action={<TextLink to="/">Go to the overview</TextLink>}>
              The address does not match any page in MCPAudit.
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
