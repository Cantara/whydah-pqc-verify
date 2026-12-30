package net.whydah.pqc;

/** The algorithms an application can choose to accept. */
public enum Algorithm {
	RS256("RS256"),
	/** RFC 9964. */
	ML_DSA_65("ML-DSA-65"),
	/** Experimental, pre-standard. See spec/whydah-hybrid-v1.md. */
	WHYDAH_HYBRID("WHYDAH-ML-DSA-65-Ed25519"),
	/** The name Whydah-OAuth2Service 4.0.0 emits. Deprecated. */
	WHYDAH_HYBRID_4_0_0("ML-DSA-65-Ed25519");

	private final String jwsName;

	Algorithm(String jwsName) {
		this.jwsName = jwsName;
	}

	public String jwsName() {
		return jwsName;
	}

	static Algorithm byName(String name) {
		for (Algorithm a : values()) {
			if (a.jwsName.equals(name)) {
				return a;
			}
		}
		return null;
	}
}
