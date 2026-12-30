package net.whydah.pqc;

/** The token was rejected. The message never contains the token. */
public class InvalidTokenException extends Exception {
	private static final long serialVersionUID = 1L;

	public InvalidTokenException(String reason) {
		super(reason);
	}
}
