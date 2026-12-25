import { RunsIndex } from "./components/RunsIndex";
import { ReportView } from "./components/ReportView";
import { Shell } from "./components/Shell";
import { useRoute } from "./lib/router";

export function App() {
  const route = useRoute();
  return (
    <Shell>
      {route.view === "runs" && <RunsIndex />}
      {route.view === "report" && <ReportView id={route.id} tab={route.tab} finding={route.finding} />}
    </Shell>
  );
}
