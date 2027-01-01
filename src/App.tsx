import { lazy, Suspense, useState } from "react";

import HandshakeExplorer from "./pages/HandshakeExplorer";
import NegotiationAnalysis from "./components/NegotiationAnalysis";
import SecurityIntelligence from "./pages/SecurityIntelligence";
import CertificateIntelligence from "./pages/CertificateIntelligence";
import ProtocolComparison from "./pages/ProtocolComparison";
import FailureIntelligence from "./pages/FailureIntelligence";
import PQCIntelligence from "./pages/PQCIntelligence";

import {
  getHandshakeScenarios,
  DEFAULT_HANDSHAKE_SCENARIO_ID,
} from "./data/handshakeScenarios";

import "./App.css";
import "./Navigation.css";
import "./LabShell.css";
import ApiStatus from "./components/ApiStatus";

import PublicDemo from "./components/PublicDemo";
const demo = import.meta.env.MODE === "pages";
const LiveTLS = demo ? () => null : lazy(() =>
  import("./pages/LiveTLS").catch(() => ({
    default: function DashboardUnavailable() {
      return (
        <main className="tls-lab" role="alert">
          <h2>Live TLS could not load</h2>
          <p>Check your local server, then reload the app.</p>
          <button type="button" onClick={() => window.location.reload()}>
            Reload app
          </button>
        </main>
      );
    },
  }))
);


// ==========================================
// 1. Application Navigation Types
// ==========================================

type ApplicationPage =

  | "HANDSHAKE"
  | "NEGOTIATION"
  | "SECURITY"
  | "CERTIFICATE"
  | "COMPARISON"
  | "FAILURE"
  | "PQC";


// ==========================================
// 2. Navigation Registry
// ==========================================

const navigationItems: {
  id: ApplicationPage;
  label: string;
}[] = [

  {
    id: "HANDSHAKE",
    label: "Handshake Explorer",
  },

  {
    id: "NEGOTIATION",
    label: "Negotiation Intelligence",
  },

  {
    id: "SECURITY",
    label: "Security Intelligence",
  },

  {
    id: "CERTIFICATE",
    label: "Certificate Intelligence",
  },

  {
    id: "COMPARISON",
    label: "Protocol Comparison",
  },

  {
    id: "FAILURE",
    label: "Failure Intelligence",
  },

  {
    id: "PQC",
    label: "PQC Intelligence",
  },

];


// ==========================================
// 3. Shared Handshake Scenario Registry
// ==========================================

const handshakeScenarios =
  getHandshakeScenarios();


// ==========================================
// 4. Main Application
// ==========================================

function App() {

  const [activePage, setActivePage] =
    useState<ApplicationPage>("HANDSHAKE");
  const [learning, setLearning] = useState(demo);

  const [
    selectedScenarioId,
    setSelectedScenarioId,
  ] = useState(DEFAULT_HANDSHAKE_SCENARIO_ID);

  const selectedScenario =

    handshakeScenarios.find(
      scenario =>
        scenario.id === selectedScenarioId
    ) ?? handshakeScenarios[0];


// ==========================================
// 5. Handshake Explorer
// ==========================================

  function renderHandshakeExplorer() {

    return (

      <HandshakeExplorer

        key={selectedScenario.id}

        scenario={selectedScenario}

        scenarios={handshakeScenarios}

        onScenarioChange={setSelectedScenarioId}

      />

    );

  }


// ==========================================
// 6. Application Page Router
// ==========================================

  function renderPage() {

    switch (activePage) {

      case "HANDSHAKE":

        return renderHandshakeExplorer();


      case "NEGOTIATION":

        return (

          <main>

            <NegotiationAnalysis

              key={selectedScenario.id}

              scenario={selectedScenario}

              scenarios={handshakeScenarios}

              onScenarioChange={setSelectedScenarioId}

            />

          </main>

        );


      case "SECURITY":

        return (

          <SecurityIntelligence

            scenario={selectedScenario}

            scenarios={handshakeScenarios}

            onScenarioChange={setSelectedScenarioId}

          />

        );


      case "CERTIFICATE":

        return <CertificateIntelligence />;


      case "COMPARISON":

        return <ProtocolComparison />;


      case "FAILURE":

        return <FailureIntelligence />;


      case "PQC":

        return <PQCIntelligence />;


      default:

        return renderHandshakeExplorer();

    }

  }


// ==========================================
// 7. Application Layout
// ==========================================

  return (

    <>

      <header className="tls-navigation lab-shell">

        <div className="tls-navigation-inner">

          <div className="tls-brand">

            <div className="tls-brand-icon">

              TLS

            </div>

            <div className="tls-brand-text">

              <strong>TLS Reality Lab</strong>

              <span>TLS Security Intelligence</span>

            </div>

          </div>


          {demo ? <nav className="tour-links" aria-label="Project">
            <a href="https://github.com/AutomateFunStuff/tls-reality-lab">GitHub</a>
            <a href="https://github.com/AutomateFunStuff/tls-reality-lab#run-the-published-image">Run live with Docker ↗</a>
          </nav> : <nav className="tls-navigation-menu lab-modes" aria-label="Workspace">
            <button type="button" className={`tls-nav-button ${learning ? "" : "active"}`}
              aria-pressed={!learning} onClick={() => setLearning(false)}>Live TLS</button>
            <button type="button" className={`tls-nav-button ${learning ? "active" : ""}`}
              aria-pressed={learning} onClick={() => setLearning(true)}>Learning Lab</button>
          </nav>}

          <div className="tls-navigation-status">

            {!demo && !learning ? <ApiStatus /> : <span className="lab-simulation">Simulation Mode</span>}

          </div>

        </div>

      </header>


      <div className="tls-page-content">

        {demo ? <PublicDemo /> : <div hidden={learning}>
          <Suspense fallback={<main className="tls-lab" role="status">Loading Live TLS…</main>}>
            <LiveTLS />
          </Suspense>
        </div>}
        {learning && <>
          <div className="lab-lessons">
            {demo ? <p>Explore seven lessons. These simulations run in your browser without contacting a TLS target.</p> :
              <p>Simulated examples · Your live result stays in this tab and is separate from these lessons.</p>}
            <nav aria-label="Learning Lab topics">
              {navigationItems.map(item => (
                <button type="button" key={item.id} aria-pressed={activePage === item.id}
                  onClick={() => setActivePage(item.id)}>{demo ? item.label.replace(" Intelligence", "").replace(" Explorer", "") : item.label}</button>
              ))}
            </nav>
          </div>
          {renderPage()}
        </>}

      </div>

    </>

  );

}

export default App;
