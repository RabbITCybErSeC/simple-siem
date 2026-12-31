import { useNavigate, useParams } from "react-router";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "../../components/ui/tabs";
import { NotFoundPage } from "../shell/AppShell";
import { LoginHistory } from "./LoginHistory";
import { ProfileSettings } from "./ProfileSettings";
import { SecuritySettings } from "./SecuritySettings";

const SECTIONS = {
  profile: { label: "Profile", title: "My profile" },
  security: { label: "Security", title: "Account security" },
  history: { label: "Login history", title: "My login history" },
} as const;

type SettingsSection = keyof typeof SECTIONS;

const SECTION_ORDER: SettingsSection[] = ["profile", "security", "history"];

function isSettingsSection(value: string): value is SettingsSection {
  return value in SECTIONS;
}

export function SettingsPage() {
  const { section } = useParams();
  const navigate = useNavigate();
  const currentSection = section ?? "";
  if (!isSettingsSection(currentSection)) {
    return <NotFoundPage />;
  }
  const heading = SECTIONS[currentSection].title;

  return (
    <>
      <title>{`${heading} · Simple SIEM`}</title>
      <div className="flex flex-col gap-4">
        <h1
          tabIndex={-1}
          className="text-xl leading-8 font-semibold tracking-tight outline-none"
        >
          {heading}
        </h1>
        <Tabs
          value={currentSection}
          onValueChange={(value) => {
            if (isSettingsSection(value)) {
              void navigate(`/settings/${value}`);
            }
          }}
          className="gap-4"
        >
          <div className="-mx-4 overflow-x-auto border-b border-border px-4 sm:mx-0 sm:px-0">
            <TabsList
              variant="line"
              aria-label="Settings sections"
              className="h-10 gap-4 p-0"
            >
              {SECTION_ORDER.map((value) => (
                <TabsTrigger
                  key={value}
                  value={value}
                  className="h-10 flex-none gap-2 px-0.5 after:bottom-0"
                >
                  {SECTIONS[value].label}
                </TabsTrigger>
              ))}
            </TabsList>
          </div>
          <TabsContent value="profile">
            <ProfileSettings />
          </TabsContent>
          <TabsContent value="security">
            <SecuritySettings />
          </TabsContent>
          <TabsContent value="history">
            <LoginHistory />
          </TabsContent>
        </Tabs>
      </div>
    </>
  );
}
