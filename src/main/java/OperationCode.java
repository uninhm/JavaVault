public enum OperationCode {
    AUTHENTICATE(0),
    SEND_FILE(1),
    GET_FILE(2),
    DELETE_FILE(3),
    LIST_FILES(4),
    CREATE_USER(5),
    GET_STORAGE_USAGE(6),
    GET_WRAPPED_FILE_KEY(7),
    CHANGE_PASSWORD(8),
    GET_PASSWORD_RESET_QUESTION(9),
    RESET_PASSWORD(10),
    SAVE_PUBLIC_KEY(11),
    GET_PUBLIC_KEY(12),
    GET_USER_PUBLIC_KEY(13),
    SHARE_FILE(14),
    GET_FILE_WRAPPED_KEY(15);

    private final int code;

    OperationCode(int code) {
        this.code = code;
    }
    
    public int getCode() {
        return code;
    }
}
