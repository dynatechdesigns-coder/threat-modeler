import { Suspense, lazy } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import ProtectedRoute from './components/ProtectedRoute.jsx';
import DashboardLayout from './components/layout/DashboardLayout.jsx';

// Route-level code splitting: each page (plus its heavy libraries — Firebase
// AI/Firestore, framer-motion, react-diff-viewer) loads on demand instead of
// inflating the initial bundle every visitor downloads.
const Landing = lazy(() => import('./pages/Landing.jsx'));
const Login = lazy(() => import('./pages/Login.jsx'));
const Dashboard = lazy(() => import('./pages/Dashboard.jsx'));
const CodeVault = lazy(() => import('./pages/CodeVault.jsx'));
const ActiveScan = lazy(() => import('./pages/ActiveScan.jsx'));
const Reports = lazy(() => import('./pages/Reports.jsx'));
const ThreatReport = lazy(() => import('./pages/ThreatReport.jsx'));
const LinkChecker = lazy(() => import('./pages/LinkChecker.jsx'));
const Compare = lazy(() => import('./pages/Compare.jsx'));
const SharedReport = lazy(() => import('./pages/SharedReport.jsx'));
const WatchedRepos = lazy(() => import('./pages/WatchedRepos.jsx'));
const HeaderChecker = lazy(() => import('./pages/HeaderChecker.jsx'));
const Admin = lazy(() => import('./pages/Admin.jsx'));
const ApiTokens = lazy(() => import('./pages/ApiTokens.jsx'));
const Billing = lazy(() => import('./pages/Billing.jsx'));
const ForgotPassword = lazy(() => import('./pages/ForgotPassword.jsx'));
const ResetPassword = lazy(() => import('./pages/ResetPassword.jsx'));
const VerifyEmail = lazy(() => import('./pages/VerifyEmail.jsx'));
const Demo = lazy(() => import('./pages/Demo.jsx'));

function RouteFallback() {
  return (
    <div className="flex min-h-screen items-center justify-center" role="status" aria-label="Loading page">
      <div className="h-8 w-8 animate-spin rounded-full border-2 border-slate-700 border-t-cyan-400" />
    </div>
  );
}

export default function App() {
  return (
    <Suspense fallback={<RouteFallback />}>
    <Routes>
      {/* Public */}
      <Route path="/" element={<Landing />} />
      <Route path="/demo" element={<Demo />} />
      <Route path="/login" element={<Login />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password" element={<ResetPassword />} />
      <Route path="/verify-email" element={<VerifyEmail />} />
      <Route path="/r/:token" element={<SharedReport />} />

      {/* App (requires sign-in) */}
      <Route
        element={
          <ProtectedRoute>
            <DashboardLayout />
          </ProtectedRoute>
        }
      >
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/vault" element={<CodeVault />} />
        <Route path="/scans/:id" element={<ActiveScan />} />
        <Route path="/links" element={<LinkChecker />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/compare" element={<Compare />} />
        <Route path="/watch" element={<WatchedRepos />} />
        <Route path="/headers" element={<HeaderChecker />} />
        <Route path="/admin" element={<Admin />} />
        <Route path="/tokens" element={<ApiTokens />} />
        <Route path="/billing" element={<Billing />} />
        <Route path="/reports/:id" element={<ThreatReport />} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
    </Suspense>
  );
}
