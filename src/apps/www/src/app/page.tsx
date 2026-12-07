import { Benchmarks } from "@/components/landing/Benchmarks";
import { DeployCta } from "@/components/landing/DeployCta";
import { Features } from "@/components/landing/Features";
import { Footer } from "@/components/landing/Footer";
import { Hero } from "@/components/landing/Hero";
import { HowItWorks } from "@/components/landing/HowItWorks";
import { LandingAuthProvider } from "@/components/landing/LandingAuthContext";
import { Navbar } from "@/components/landing/Navbar";
import { WorkbenchPreview } from "@/components/landing/WorkbenchPreview";
import { getServerUser } from "@/lib/auth/session";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const initialUser = await getServerUser();

  return (
    <LandingAuthProvider initialUser={initialUser}>
      <Navbar />
      <main id="main">
        <Hero />
        <WorkbenchPreview />
        <Benchmarks />
        <HowItWorks />
        <Features />
        <DeployCta />
      </main>
      <Footer />
    </LandingAuthProvider>
  );
}
