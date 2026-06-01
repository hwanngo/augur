import { useEffect } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import useAuthStore, { setNavigate } from './store/auth';
import RequireAuth from './routes/RequireAuth';
import RequireRole from './routes/RequireRole';
import AppShell from './layout/AppShell';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import Scenarios from './pages/Scenarios';
import UsersPage from './pages/Users';
import Topology from './pages/Topology';
import HostRisk from './pages/HostRisk';
import CoverageGaps from './pages/CoverageGaps';
import AttackPaths from './pages/AttackPaths';
import Intel from './pages/Intel';
import Timeline from './pages/Timeline';
import Pivot from './pages/Pivot';
import Campaign from './pages/Campaign';
import Handover from './pages/Handover';
import Drill from './pages/Drill';
import Account from './pages/Account';
import Sessions from './pages/Sessions';
import Audit from './pages/Audit';
import Candidates from './pages/Candidates';
import Alerts from './pages/Alerts';
import Hunts from './pages/Hunts';
import Stack from './pages/Stack';

function AuthBootstrap({ children }: { children: React.ReactNode }) {
  const bootstrap = useAuthStore((s) => s.bootstrap);
  const status = useAuthStore((s) => s.status);

  useEffect(() => {
    if (status === 'loading') {
      void bootstrap();
    }
  }, [bootstrap, status]);

  return <>{children}</>;
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthBootstrap>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route
            element={
              <RequireAuth>
                <AppShell />
              </RequireAuth>
            }
          >
            <Route index element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/scenarios" element={<Scenarios />} />
            <Route path="/topology" element={<Topology />} />
            <Route path="/host-risk" element={<HostRisk />} />
            <Route path="/coverage-gaps" element={<CoverageGaps />} />
            <Route path="/attack-paths" element={<AttackPaths />} />
            <Route path="/intel" element={<Intel />} />
            <Route path="/timeline" element={<Timeline />} />
            <Route path="/pivot" element={<Pivot />} />
            <Route path="/campaign" element={<Campaign />} />
            <Route path="/handover" element={<Handover />} />
            <Route path="/account" element={<Account />} />
            <Route path="/sessions" element={<Sessions />} />
            <Route
              path="/candidates"
              element={
                <RequireRole role="analyst">
                  <Candidates />
                </RequireRole>
              }
            />
            <Route path="/alerts" element={<RequireRole role="analyst"><Alerts /></RequireRole>} />
            <Route path="/drill" element={<RequireRole role="analyst"><Drill /></RequireRole>} />
            <Route path="/hunts" element={<Hunts />} />
            <Route path="/stack" element={<Stack />} />
            <Route
              path="/users"
              element={
                <RequireRole role="admin">
                  <UsersPage />
                </RequireRole>
              }
            />
            <Route
              path="/audit"
              element={
                <RequireRole role="admin">
                  <Audit />
                </RequireRole>
              }
            />
          </Route>
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </AuthBootstrap>
    </BrowserRouter>
  );
}

// Export setNavigate for use in non-component contexts
export { setNavigate };
