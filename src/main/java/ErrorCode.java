public enum ErrorCode {
    SUCCESS(0),
    AUTHENTICATION_FAILED(1),
    FILE_NOT_FOUND(2),
    FILE_ALREADY_EXISTS(3),
    INVALID_OPERATION(4),
    INTERNAL_SERVER_ERROR(5),
    NOT_AUTHENTICATED(6),
    WEAK_PASSWORD(7),
    USERNAME_EXISTS(8),
    INVALID_USERNAME(9),
    FILE_TOO_LARGE(10),
    STORAGE_QUOTA_EXCEEDED(11),
    ACCOUNT_LOCKED(12),
    PASSWORD_RESET_NOT_CONFIGURED(13),
    USER_NOT_FOUND(14),
    PUBLIC_KEY_NOT_FOUND(15),
    UNKNOWN_ERROR(999);

    private final int code;

    ErrorCode(int code) {
        this.code = code;
    }

    public int getCode() {
        return code;
    }
    
    static ErrorCode fromCode(int code) {
        for (ErrorCode errorCode : ErrorCode.values()) {
            if (errorCode.getCode() == code) {
                return errorCode;
            }
        }
        return UNKNOWN_ERROR;
    }
}