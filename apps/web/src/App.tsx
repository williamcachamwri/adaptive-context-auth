import { useEffect, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { Nav } from "./components/Nav";
import { useAuthStore } from "./store/authStore";
import { api } from "./lib/api";
import { RegisterPage } from "./pages/RegisterPage";
import { LoginPage } from "./pages/LoginPage";
import { StepUpPage } from "./pages/StepUpPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DevicesPage } from "./pages/DevicesPage";
import { SecurityActivityPage } from "./pages/SecurityActivityPage";
import { SecuritySettingsPage } from "./pages/SecuritySettingsPage";

type MeResponse = {
  user: { id: string; email: string; displayName: string };
  session: { id: string; userId: string; deviceId: string; expiresAt: string };
};

function Protected({ children }: { children: JSX.Element }) {
  const user = useAuthStore((s) => s.user);
  const location = useLocation();
  if (!user) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return children;
}

export default function App() {
  const setAuth = useAuthStore((s) => s.setAuth);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .request<MeResponse>("/me")
      .then((result) => setAuth(result.user, result.session))
      .catch(() => setAuth(null, null))
      .finally(() => setLoading(false));
  }, [setAuth]);

  if (loading) {
    return <div className="container">Loading...</div>;
  }

  return (
    <div>
      <Nav />
      <main className="container">
        <Routes>
          <Route path="/" element={<Navigate to="/login" replace />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/step-up" element={<StepUpPage />} />
          <Route
            path="/dashboard"
            element={
              <Protected>
                <DashboardPage />
              </Protected>
            }
          />
          <Route
            path="/devices"
            element={
              <Protected>
                <DevicesPage />
              </Protected>
            }
          />
          <Route
            path="/security-activity"
            element={
              <Protected>
                <SecurityActivityPage />
              </Protected>
            }
          />
          <Route
            path="/settings/security"
            element={
              <Protected>
                <SecuritySettingsPage />
              </Protected>
            }
          />
        </Routes>
      </main>
    </div>
  );
}
