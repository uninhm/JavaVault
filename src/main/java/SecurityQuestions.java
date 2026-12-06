import java.util.Map;

/** Fixed security questions available during account creation and password recovery. */
final class SecurityQuestions {
    static final int MOTHER_MAIDEN_NAME = 1;
    static final int CHILDHOOD_FRIEND = 2;
    static final int FAVORITE_L3_SUBJECT = 3;

    private static final Map<Integer, String> QUESTIONS = Map.of(
            MOTHER_MAIDEN_NAME, "What is your mother's maiden name?",
            CHILDHOOD_FRIEND, "What was the name of your best childhood friend?",
            FAVORITE_L3_SUBJECT,
                    "What was your favorite subject in the third year of the Computer Science degree at INU Champollion?");

    private SecurityQuestions() {
    }

    static String question(int id) {
        String question = QUESTIONS.get(id);
        if (question == null) {
            throw new IllegalArgumentException("Unknown security question");
        }
        return question;
    }

    static Map<Integer, String> all() {
        return QUESTIONS;
    }

    static boolean isValidId(int id) {
        return QUESTIONS.containsKey(id);
    }
}
