import "./styles.css";

export const metadata = {
  title: "Forge · Local security preview",
  description: "Inspect local Forge scan findings and remediation.",
};

export default function Layout({ children }) {
  return <html lang="en"><body>{children}</body></html>;
}
