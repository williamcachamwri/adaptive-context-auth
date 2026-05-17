import { Link } from "react-router-dom";

const links: Array<{ to: string; label: string }> = [
  { to: "/dashboard", label: "Dashboard" },
  { to: "/devices", label: "Devices" },
  { to: "/security-activity", label: "Security Activity" },
  { to: "/settings/security", label: "Security Settings" }
];

export function Nav() {
  return (
    <nav className="nav">
      <Link to="/login" className="brand">
        Adaptive Context-Bound Authentication
      </Link>
      <div className="nav-links">
        {links.map((link) => (
          <Link key={link.to} to={link.to}>
            {link.label}
          </Link>
        ))}
      </div>
    </nav>
  );
}
