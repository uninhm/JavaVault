import java.util.ArrayList;
import java.util.List;

/**
 * Defines and validates passwords accepted for JavaVault accounts.
 *
 * <p>Passwords must contain at least 12 characters, including uppercase,
 * lowercase, numeric, and special characters.</p>
 */
final class PasswordPolicy {
    private static final int MINIMUM_LENGTH = 12;

    private PasswordPolicy() {
    }

    /**
     * Validates a password against the account password policy.
     *
     * @param password plaintext password to validate
     * @throws IllegalArgumentException if the password does not meet the policy
     */
    static void validate(String password) {
        if (password == null || password.isBlank()) {
            throw new IllegalArgumentException("Password must not be blank");
        }

        List<String> requirements = new ArrayList<>();
        if (password.length() < MINIMUM_LENGTH) {
            requirements.add("at least " + MINIMUM_LENGTH + " characters");
        }
        if (password.chars().noneMatch(Character::isUpperCase)) {
            requirements.add("an uppercase letter");
        }
        if (password.chars().noneMatch(Character::isLowerCase)) {
            requirements.add("a lowercase letter");
        }
        if (password.chars().noneMatch(Character::isDigit)) {
            requirements.add("a digit");
        }
        if (password.chars().noneMatch(character -> !Character.isLetterOrDigit(character))) {
            requirements.add("a special character");
        }

        if (!requirements.isEmpty()) {
            throw new IllegalArgumentException("Weak password: it must include "
                    + String.join(", ", requirements) + ".");
        }
    }

    /**
     * Returns a short description of the password requirements.
     *
     * @return requirements suitable for display in a user interface
     */
    static String requirementsDescription() {
        return "Use at least 12 characters with uppercase, lowercase, a digit, and a special character.";
    }
}
