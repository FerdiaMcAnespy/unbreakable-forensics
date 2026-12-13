package uk.uf.fixture;

import java.net.URL;

/** A tiny class of my own, compiled to a real DEX as a test fixture for Unbreakable Forensics. */
public class Hello {
    static final String MARKER = "UF-FIXTURE-DEX";

    public static void main(String[] args) throws Exception {
        System.out.println(MARKER);
        System.out.println(address());
    }

    /** Builds a URL from an invented example address; nothing is ever fetched. */
    static URL address() throws Exception {
        return new URL("https://invented.example/uf-fixture");
    }

    /** Never called: it only gives the sensitive API list (Runtime.exec) a reference to find. */
    static Process neverCalled() throws Exception {
        return Runtime.getRuntime().exec(new String[] {"true"});
    }
}
