import type { RouteObject } from "react-router";
import { Navigate } from "react-router";
import { UsersPage } from "./features/admin/UsersPage";
import { LoginPage } from "./features/auth/LoginPage";
import { RequireSession } from "./features/auth/session";
import { CasesPage } from "./features/cases/CasesPage";
import { DetectionsPage } from "./features/detections/DetectionsPage";
import { PolicyLayout } from "./features/policy/PolicyLayout";
import { PolicyPage } from "./features/policy/PolicyPage";
import { RolesPage } from "./features/policy/RolesPage";
import { RecoveryPage } from "./features/recovery/RecoveryPage";
import { SettingsPage } from "./features/settings/SettingsPage";
import { AppShell, NotFoundPage } from "./features/shell/AppShell";

export const routes: RouteObject[] = [
  { path: "/login", element: <LoginPage /> },
  {
    element: <RequireSession />,
    children: [
      {
        element: <AppShell />,
        children: [
          { index: true, element: <Navigate to="/cases" replace /> },
          { path: "cases", element: <CasesPage /> },
          { path: "cases/:caseNumber", element: <CasesPage /> },
          { path: "detections", element: <DetectionsPage /> },
          { path: "detections/:detectionId", element: <DetectionsPage /> },
          { path: "admin/users", element: <UsersPage /> },
          {
            element: <PolicyLayout />,
            children: [
              { path: "admin/roles", element: <RolesPage /> },
              { path: "admin/policy", element: <PolicyPage /> },
            ],
          },
          { path: "admin/recovery", element: <RecoveryPage /> },
          {
            path: "settings",
            element: <Navigate to="/settings/profile" replace />,
          },
          { path: "settings/:section", element: <SettingsPage /> },
          { path: "*", element: <NotFoundPage /> },
        ],
      },
    ],
  },
];
