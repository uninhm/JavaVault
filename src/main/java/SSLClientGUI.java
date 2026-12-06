import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.GridLayout;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.util.List;
import java.util.Locale;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;

/**
 * Swing desktop interface for authenticating with and managing a JavaVault server.
 * Network operations run in SwingWorker background threads so the UI remains responsive.
 */
public class SSLClientGUI extends JFrame {
    private final JTextField usernameField = new JTextField("", 18);
    private final JPasswordField passwordField = new JPasswordField("", 18);
    private final JButton connectButton = new JButton("Connect");
    private final JButton createAccountButton = new JButton("Create Account");
    private final JButton resetPasswordButton = new JButton("Forgot your password ?");
    private final JButton uploadButton = new JButton("Upload");
    private final JButton downloadButton = new JButton("Download");
    private final JButton shareButton = new JButton("Share");
    private final JButton deleteButton = new JButton("Delete");
    private final JButton refreshButton = new JButton("Refresh");
    private final JButton changePasswordButton = new JButton("Change Password");
    private final JButton exportDataButton = new JButton("Export Data");
    private final JButton logoutButton = new JButton("Log Out");
    private final DefaultListModel<String> fileListModel = new DefaultListModel<>();
    private final JList<String> fileList = new JList<>(fileListModel);
    private final JLabel storageUsageLabel = new JLabel("Storage used : —");
    private final JTextArea statusArea = new JTextArea(5, 40);
    private final JProgressBar uploadProgressBar = new JProgressBar(0, 100);

    private SSLClient client;

    /**
     * Constructs the JavaVault client window and initializes its controls.
     */
    public SSLClientGUI() {
        super("JavaVault Client");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);

        JPanel loginPanel = new JPanel(new GridBagLayout());
        loginPanel.setBorder(BorderFactory.createTitledBorder("Login"));
        GridBagConstraints constraints = new GridBagConstraints();
        constraints.insets = new Insets(4, 4, 4, 4);
        constraints.fill = GridBagConstraints.HORIZONTAL;

        constraints.gridx = 0;
        constraints.gridy = 0;
        loginPanel.add(new JLabel("Username:"), constraints);
        constraints.gridx = 1;
        loginPanel.add(usernameField, constraints);

        constraints.gridx = 0;
        constraints.gridy = 1;
        loginPanel.add(new JLabel("Password:"), constraints);
        constraints.gridx = 1;
        loginPanel.add(passwordField, constraints);

        constraints.gridx = 1;
        constraints.gridy = 2;
        loginPanel.add(connectButton, constraints);

        constraints.gridy = 3;
        loginPanel.add(createAccountButton, constraints);
        constraints.gridy = 4;
        loginPanel.add(resetPasswordButton, constraints);

        fileList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        JPanel filesPanel = new JPanel(new BorderLayout(4, 4));
        filesPanel.setBorder(BorderFactory.createTitledBorder("Vault Files"));
        filesPanel.add(storageUsageLabel, BorderLayout.NORTH);
        filesPanel.add(new JScrollPane(fileList), BorderLayout.CENTER);

        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        buttonPanel.add(uploadButton);
        buttonPanel.add(downloadButton);
        buttonPanel.add(shareButton);
        buttonPanel.add(deleteButton);
        buttonPanel.add(refreshButton);
        buttonPanel.add(changePasswordButton);
        buttonPanel.add(exportDataButton);
        buttonPanel.add(logoutButton);
        filesPanel.add(buttonPanel, BorderLayout.SOUTH);

        statusArea.setEditable(false);
        statusArea.setLineWrap(true);
        statusArea.setWrapStyleWord(true);
        uploadProgressBar.setStringPainted(true);
        uploadProgressBar.setVisible(false);
        JPanel statusPanel = new JPanel(new BorderLayout());
        statusPanel.setBorder(BorderFactory.createTitledBorder("Status"));
        statusPanel.add(new JScrollPane(statusArea), BorderLayout.CENTER);
        statusPanel.add(uploadProgressBar, BorderLayout.SOUTH);

        JPanel mainPanel = new JPanel(new BorderLayout(8, 8));
        mainPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        mainPanel.add(loginPanel, BorderLayout.NORTH);
        mainPanel.add(filesPanel, BorderLayout.CENTER);
        mainPanel.add(statusPanel, BorderLayout.SOUTH);

        setContentPane(mainPanel);
        setOperationsEnabled(false);

        connectButton.addActionListener(event -> connect());
        createAccountButton.addActionListener(event -> createAccount());
        resetPasswordButton.addActionListener(event -> resetPassword());
        refreshButton.addActionListener(event -> refreshFiles());
        uploadButton.addActionListener(event -> uploadFile());
        downloadButton.addActionListener(event -> downloadFile());
        shareButton.addActionListener(event -> shareFile());
        deleteButton.addActionListener(event -> deleteFile());
        changePasswordButton.addActionListener(event -> changePassword());
        exportDataButton.addActionListener(event -> exportData());
        logoutButton.addActionListener(event -> logout());

        addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowClosing(java.awt.event.WindowEvent event) {
                closeClient();
            }
        });

        pack();
        setLocationRelativeTo(null);
    }

    /**
     * Enables or disables vault operations.
     *
     * @param enabled true to enable vault operations, false to disable them
     */
    private void setOperationsEnabled(boolean enabled) {
        uploadButton.setEnabled(enabled);
        downloadButton.setEnabled(enabled);
        shareButton.setEnabled(enabled);
        deleteButton.setEnabled(enabled);
        refreshButton.setEnabled(enabled);
        changePasswordButton.setEnabled(enabled);
        exportDataButton.setEnabled(enabled);
        logoutButton.setEnabled(enabled);
    }

    /**
     * Opens an SSL connection and authenticates using the entered credentials.
     * Credentials are cleared after the authentication attempt.
     */
    private void connect() {
        String username = usernameField.getText().trim();
        char[] password = passwordField.getPassword();
        if (username.isEmpty() || password.length == 0) {
            status("Enter a username and password.");
            return;
        }

        closeClient();
        setOperationsEnabled(false);
        setButtonsEnabled(false);
        showProgress("Connecting...");
        status("Connecting...");

        new SwingWorker<ErrorCode, Void>() {
            private SSLClient newClient;

            @Override
            protected ErrorCode doInBackground() throws Exception {
                newClient = new SSLClient();
                return newClient.authenticate(username, new String(password));
            }

            @Override
            protected void done() {
                hideProgress();
                try {
                    ErrorCode result = get();
                    if (result == ErrorCode.SUCCESS) {
                        client = newClient;
                        setOperationsEnabled(true);
                        status("Connected and authenticated as " + username + ".");
                        refreshFiles();
                    } else {
                        newClient.close();
                        status(result == ErrorCode.ACCOUNT_LOCKED
                                ? "Account locked after 5 failed attempts. Try again in 5 minutes."
                                : "Authentication failed: " + result);
                    }
                } catch (Exception exception) {
                    if (newClient != null) {
                        try {
                            newClient.close();
                        } catch (IOException ignored) {
                        }
                    }
                    status("Connection failed: " + exceptionMessage(exception));
                } finally {
                    java.util.Arrays.fill(password, '\0');
                    passwordField.setText("");
                    setButtonsEnabled(client == null);
                }
            }
        }.execute();
    }

    /** Closes the authenticated connection and returns the interface to the login state. */
    private void logout() {
        closeClient();
        setOperationsEnabled(false);
        setButtonsEnabled(true);
        fileListModel.clear();
        storageUsageLabel.setText("Storage used : —");
        passwordField.setText("");
        uploadProgressBar.setValue(0);
        hideProgress();
        status("Logged out.");
    }

    /** Exports the account name and encrypted vault files to a local ZIP archive. */
    private void exportData() {
        if (client == null) {
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export Vault Data");
        chooser.setSelectedFile(new File(usernameField.getText().trim() + "-JavaVault-export.zip"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File selectedFile = chooser.getSelectedFile();
        String fileName = selectedFile.getName();
        if (!fileName.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            selectedFile = new File(selectedFile.getParentFile(), fileName + ".zip");
        }
        Path archivePath = selectedFile.toPath();
        if (Files.exists(archivePath)
                && JOptionPane.showConfirmDialog(this, "Replace the existing archive?",
                        "Confirm Export", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) {
            return;
        }

        setOperationsEnabled(false);
        showProgress("Exporting encrypted Vault data...");
        status("Exporting encrypted Vault data...");
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                client.exportData(archivePath);
                return null;
            }

            @Override
            protected void done() {
                hideProgress();
                setOperationsEnabled(true);
                try {
                    get();
                    status("Encrypted Vault data exported to " + archivePath + ".");
                } catch (Exception exception) {
                    status("Export failed: " + exceptionMessage(exception));
                }
            }
        }.execute();
    }

    /**
     * Refreshes the file list displayed for the authenticated user.
     */
    private void refreshFiles() {
        if (client == null) {
            return;
        }
        setOperationsEnabled(false);
        showProgress("Loading files...");
        status("Loading files...");

        new SwingWorker<VaultViewData, Void>() {
            @Override
            protected VaultViewData doInBackground() throws Exception {
                Result<List<String>> files = client.listFiles();
                if (files.errorCode() != ErrorCode.SUCCESS) {
                    return new VaultViewData(files.errorCode(), List.of(), null);
                }
                Result<StorageUsage> usage = client.getStorageUsage();
                return new VaultViewData(usage.errorCode(), files.data(), usage.data());
            }

            @Override
            protected void done() {
                hideProgress();
                setOperationsEnabled(true);
                try {
                    VaultViewData result = get();
                    fileListModel.clear();
                    if (result.errorCode() == ErrorCode.SUCCESS && result.storageUsage() != null) {
                        for (String fileName : result.files()) {
                            fileListModel.addElement(fileName);
                        }
                        updateStorageUsage(result.storageUsage());
                        status("Found " + fileListModel.size() + " file(s).");
                    } else {
                        status("Could not list files: " + result.errorCode());
                    }
                } catch (Exception exception) {
                    status("Could not list files: " + exceptionMessage(exception));
                }
            }
        }.execute();
    }

    private void updateStorageUsage(StorageUsage usage) {
        DecimalFormat format = new DecimalFormat("0.#",
                DecimalFormatSymbols.getInstance(Locale.ROOT));
        double usedGb = usage.usedBytes() / 1_000_000_000.0;
        double remainingGb = usage.remainingBytes() / 1_000_000_000.0;
        double quotaGb = usage.quotaBytes() / 1_000_000_000.0;
        storageUsageLabel.setText("<html>Storage used : "
                + format.format(usedGb) + "GB (" + usage.usedPercent() + "%) / "
                + format.format(quotaGb) + "GB<br>Storage left : "
                + format.format(remainingGb) + "GB</html>");
    }

    private record VaultViewData(ErrorCode errorCode, List<String> files, StorageUsage storageUsage) {
    }

    /** Opens a file chooser and uploads the selected local file. */
    private void uploadFile() {
        if (client == null) {
            return;
        }
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File file = chooser.getSelectedFile();
        setOperationsEnabled(false);
        showUploadProgress();
        status("Uploading " + file.getName() + "...");

        new SwingWorker<ErrorCode, Integer>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                return client.sendFile(file.getAbsolutePath(), this::publish);
            }

            @Override
            protected void process(List<Integer> progressUpdates) {
                if (!progressUpdates.isEmpty()) {
                    uploadProgressBar.setValue(progressUpdates.get(progressUpdates.size() - 1));
                }
            }

            @Override
            protected void done() {
                hideProgress();
                setOperationsEnabled(true);
                try {
                    ErrorCode result = get();
                    if (result == ErrorCode.SUCCESS) {
                        status("Uploaded " + file.getName() + ".");
                    } else if (result == ErrorCode.STORAGE_QUOTA_EXCEEDED) {
                        status("Upload failed: this account's storage quota is full.");
                    } else {
                        status("Upload failed: " + result);
                    }
                    if (result == ErrorCode.SUCCESS) {
                        refreshFiles();
                    }
                } catch (Exception exception) {
                    status("Upload failed: " + exceptionMessage(exception));
                }
            }
        }.execute();
    }

    /** Changes the current account password after confirming the old password. */
    private void changePassword() {
        if (client == null) {
            return;
        }

        JPasswordField currentPasswordField = new JPasswordField(18);
        JPasswordField newPasswordField = new JPasswordField(18);
        JPasswordField confirmPasswordField = new JPasswordField(18);
        JPanel fields = new JPanel(new GridLayout(0, 1, 4, 4));
        fields.add(new JLabel("Current password:"));
        fields.add(currentPasswordField);
        fields.add(new JLabel("New password:"));
        fields.add(newPasswordField);
        fields.add(new JLabel("Confirm new password:"));
        fields.add(confirmPasswordField);
        fields.add(new JLabel(PasswordPolicy.requirementsDescription()));

        int answer = JOptionPane.showConfirmDialog(this, fields, "Change Password",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (answer != JOptionPane.OK_OPTION) {
            currentPasswordField.setText("");
            newPasswordField.setText("");
            confirmPasswordField.setText("");
            return;
        }

        char[] currentPassword = currentPasswordField.getPassword();
        char[] newPassword = newPasswordField.getPassword();
        char[] confirmedPassword = confirmPasswordField.getPassword();
        currentPasswordField.setText("");
        newPasswordField.setText("");
        confirmPasswordField.setText("");

        if (!java.util.Arrays.equals(newPassword, confirmedPassword)) {
            java.util.Arrays.fill(currentPassword, '\0');
            java.util.Arrays.fill(newPassword, '\0');
            java.util.Arrays.fill(confirmedPassword, '\0');
            status("The new passwords do not match.");
            return;
        }
        java.util.Arrays.fill(confirmedPassword, '\0');

        setOperationsEnabled(false);
        showProgress("Changing password and re-encrypting Vault files...");
        status("Changing password...");
        new SwingWorker<ErrorCode, Void>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                return client.changePassword(new String(currentPassword), new String(newPassword));
            }

            @Override
            protected void done() {
                hideProgress();
                setOperationsEnabled(true);
                java.util.Arrays.fill(currentPassword, '\0');
                java.util.Arrays.fill(newPassword, '\0');
                try {
                    ErrorCode result = get();
                    if (result == ErrorCode.SUCCESS) {
                        status("Password changed. All Vault files were re-encrypted with the new key.");
                    } else if (result == ErrorCode.AUTHENTICATION_FAILED) {
                        status("Password change failed: current password is incorrect.");
                    } else if (result == ErrorCode.ACCOUNT_LOCKED) {
                        status("Password change failed: account is locked for 5 minutes.");
                    } else if (result == ErrorCode.WEAK_PASSWORD) {
                        status("Password change failed: " + PasswordPolicy.requirementsDescription());
                    } else {
                        status("Password change failed: " + result);
                    }
                } catch (Exception exception) {
                    status("Password change failed: " + exceptionMessage(exception));
                }
            }
        }.execute();
    }

    /** Downloads the currently selected vault file to a chosen local folder. */
    private void downloadFile() {
        if (client == null) {
            return;
        }
        String fileName = fileList.getSelectedValue();
        if (fileName == null) {
            status("Select a file to download.");
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        chooser.setDialogTitle("Choose Download Folder");
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File destination = chooser.getSelectedFile();
        setOperationsEnabled(false);
        showProgress("Downloading " + fileName + "...");
        status("Downloading " + fileName + "...");

        new SwingWorker<ErrorCode, Void>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                return client.getFile(fileName, destination.getAbsolutePath());
            }

            @Override
            protected void done() {
                hideProgress();
                setOperationsEnabled(true);
                try {
                    ErrorCode result = get();
                    status(result == ErrorCode.SUCCESS
                            ? "Downloaded " + fileName + " to " + destination.getAbsolutePath()
                            : "Download failed: " + result);
                } catch (Exception exception) {
                    status("Download failed: " + exceptionMessage(exception));
                }
            }
        }.execute();
    }

    /**
     * Deletes the selected file from the vault.
     * Asks for user confirmation before proceeding with the deletion.
     */
    private void deleteFile() {
        if (client == null) {
            return;
        }
        String fileName = fileList.getSelectedValue();
        if (fileName == null) {
            status("Select a file to delete.");
            return;
        }

        int answer = JOptionPane.showConfirmDialog(this,
                "Delete \"" + fileName + "\"?",
                "Confirm Delete",
                JOptionPane.YES_NO_OPTION);
        if (answer != JOptionPane.YES_OPTION) {
            return;
        }

        setOperationsEnabled(false);
        showProgress("Deleting " + fileName + "...");
        status("Deleting " + fileName + "...");

        new SwingWorker<ErrorCode, Void>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                return client.deleteFile(fileName);
            }

            @Override
            protected void done() {
                hideProgress();
                setOperationsEnabled(true);
                try {
                    ErrorCode result = get();
                    status(result == ErrorCode.SUCCESS
                            ? "Deleted " + fileName + "."
                            : "Delete failed: " + result);
                    if (result == ErrorCode.SUCCESS) {
                        refreshFiles();
                    }
                } catch (Exception exception) {
                    status("Delete failed: " + exceptionMessage(exception));
                }
            }
        }.execute();
    }

    /** Shares the selected encrypted file with another registered JavaVault user. */
    private void shareFile() {
        if (client == null) {
            return;
        }
        String fileName = fileList.getSelectedValue();
        if (fileName == null) {
            status("Select a file to share.");
            return;
        }

        String recipient = JOptionPane.showInputDialog(this,
                "Share \"" + fileName + "\" with username:",
                "Share File", JOptionPane.PLAIN_MESSAGE);
        if (recipient == null) {
            return;
        }
        String recipientUsername = recipient.trim();
        if (recipientUsername.isEmpty()) {
            status("Enter the recipient's username.");
            return;
        }

        setOperationsEnabled(false);
        showProgress("Sharing " + fileName + "...");
        status("Sharing " + fileName + "...");
        new SwingWorker<ErrorCode, Void>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                return client.shareFile(fileName, recipientUsername);
            }

            @Override
            protected void done() {
                hideProgress();
                setOperationsEnabled(true);
                try {
                    ErrorCode result = get();
                    if (result == ErrorCode.SUCCESS) {
                        status("Copied " + fileName + " to " + recipientUsername + "'s Vault.");
                    } else if (result == ErrorCode.USER_NOT_FOUND) {
                        status("Sharing failed: no account named " + recipientUsername + ".");
                    } else if (result == ErrorCode.PUBLIC_KEY_NOT_FOUND) {
                        status("Sharing failed: the recipient has no registered public key.");
                    } else {
                        status("Sharing failed: " + result);
                    }
                } catch (Exception exception) {
                    status("Sharing failed: " + exceptionMessage(exception));
                }
            }
        }.execute();
    }

    /**
     * Enables or disables login controls.
     *
     * @param enabled true to enable login controls, false to disable them
     */
    private void setButtonsEnabled(boolean enabled) {
        connectButton.setEnabled(enabled);
        createAccountButton.setEnabled(enabled);
        resetPasswordButton.setEnabled(enabled);
        usernameField.setEnabled(enabled);
        passwordField.setEnabled(enabled);
    }

    /** Closes the active SSL client, if one exists. */
    private void closeClient() {
        if (client != null) {
            try {
                client.close();
            } catch (IOException ignored) {
            }
            client = null;
        }
    }

    /**
     * Displays a message in the status area.
     *
     * @param message message to display
     */
    private void status(String message) {
        statusArea.setText(message);
    }

    private void showProgress(String message) {
        uploadProgressBar.setIndeterminate(true);
        uploadProgressBar.setString(message);
        uploadProgressBar.setVisible(true);
    }

    private void showUploadProgress() {
        uploadProgressBar.setIndeterminate(false);
        uploadProgressBar.setString(null);
        uploadProgressBar.setValue(0);
        uploadProgressBar.setVisible(true);
    }

    private void hideProgress() {
        uploadProgressBar.setIndeterminate(false);
        uploadProgressBar.setString(null);
        uploadProgressBar.setValue(0);
        uploadProgressBar.setVisible(false);
    }

    /**
     * Extracts a readable message from an exception or Swing execution exception.
     *
     * @param exception exception to inspect
     * @return the underlying error message or its exception class name
     */
    private static String exceptionMessage(Exception exception) {
        Throwable cause = exception;
        if (exception instanceof java.util.concurrent.ExecutionException
                && exception.getCause() != null) {
            cause = exception.getCause();
        }
        String message = cause.getMessage();
        return message == null || message.isBlank() ? cause.getClass().getSimpleName() : message;
    }

    /**
     * Starts the JavaVault Swing application on the event-dispatch thread.
     *
     * @param args command-line arguments, currently unused
     */
    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            new SSLClientGUI().setVisible(true);
        });
    }

    /**
     * Opens a dialog and creates a new account using the entered credentials.
     * Passwords are validated locally before they are sent to the server.
     */
    private void createAccount() {
        JTextField newUsername = new JTextField(18);
        JPasswordField newPassword = new JPasswordField(18);
        JPasswordField confirmPassword = new JPasswordField(18);
        JComboBox<SecurityQuestionOption> firstQuestion = createSecurityQuestionSelector();
        JComboBox<SecurityQuestionOption> secondQuestion = createSecurityQuestionSelector();
        secondQuestion.setSelectedIndex(1);
        JPasswordField firstAnswer = new JPasswordField(18);
        JPasswordField secondAnswer = new JPasswordField(18);

        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints constraints = new GridBagConstraints();
        constraints.insets = new Insets(4, 4, 4, 4);
        constraints.fill = GridBagConstraints.HORIZONTAL;

        constraints.gridx = 0;
        constraints.gridy = 0;
        panel.add(new JLabel("Username:"), constraints);
        constraints.gridx = 1;
        panel.add(newUsername, constraints);

        constraints.gridx = 0;
        constraints.gridy = 1;
        panel.add(new JLabel("Password:"), constraints);
        constraints.gridx = 1;
        panel.add(newPassword, constraints);

        constraints.gridx = 0;
        constraints.gridy = 2;
        panel.add(new JLabel("Confirm:"), constraints);
        constraints.gridx = 1;
        panel.add(confirmPassword, constraints);

        constraints.gridx = 0;
        constraints.gridy = 3;
        panel.add(new JLabel("Security question 1:"), constraints);
        constraints.gridx = 1;
        panel.add(firstQuestion, constraints);

        constraints.gridx = 0;
        constraints.gridy = 4;
        panel.add(new JLabel("Answer 1:"), constraints);
        constraints.gridx = 1;
        panel.add(firstAnswer, constraints);

        constraints.gridx = 0;
        constraints.gridy = 5;
        panel.add(new JLabel("Security question 2:"), constraints);
        constraints.gridx = 1;
        panel.add(secondQuestion, constraints);

        constraints.gridx = 0;
        constraints.gridy = 6;
        panel.add(new JLabel("Answer 2:"), constraints);
        constraints.gridx = 1;
        panel.add(secondAnswer, constraints);

        constraints.gridx = 0;
        constraints.gridy = 7;
        constraints.gridwidth = 2;
        panel.add(new JLabel(PasswordPolicy.requirementsDescription()), constraints);

        int answer = JOptionPane.showConfirmDialog(this, panel,
                "Create Account", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE);
        if (answer != JOptionPane.OK_OPTION) {
            return;
        }

        String username = newUsername.getText().trim();
        char[] password = newPassword.getPassword();
        char[] confirmation = confirmPassword.getPassword();
        char[] answer1 = firstAnswer.getPassword();
        char[] answer2 = secondAnswer.getPassword();
        SecurityQuestionOption question1 = (SecurityQuestionOption) firstQuestion.getSelectedItem();
        SecurityQuestionOption question2 = (SecurityQuestionOption) secondQuestion.getSelectedItem();

        if (question1 == null || question2 == null || question1.id() == question2.id()) {
            status("Choose two different security questions.");
            java.util.Arrays.fill(password, '\0');
            java.util.Arrays.fill(confirmation, '\0');
            java.util.Arrays.fill(answer1, '\0');
            java.util.Arrays.fill(answer2, '\0');
            return;
        }
        if (answer1.length == 0 || answer2.length == 0) {
            status("Provide an answer for each security question.");
            java.util.Arrays.fill(password, '\0');
            java.util.Arrays.fill(confirmation, '\0');
            java.util.Arrays.fill(answer1, '\0');
            java.util.Arrays.fill(answer2, '\0');
            return;
        }
        if (!java.util.Arrays.equals(password, confirmation)) {
            status("Passwords do not match.");
            java.util.Arrays.fill(password, '\0');
            java.util.Arrays.fill(confirmation, '\0');
            java.util.Arrays.fill(answer1, '\0');
            java.util.Arrays.fill(answer2, '\0');
            return;
        }

        try {
            PasswordPolicy.validate(new String(password));
        } catch (IllegalArgumentException exception) {
            status(exception.getMessage());
            java.util.Arrays.fill(password, '\0');
            java.util.Arrays.fill(confirmation, '\0');
            java.util.Arrays.fill(answer1, '\0');
            java.util.Arrays.fill(answer2, '\0');
            return;
        }

        setButtonsEnabled(false);
        showProgress("Creating account...");
        status("Creating account...");

        new SwingWorker<ErrorCode, Void>() {
            private SSLClient registrationClient;

            @Override
            protected ErrorCode doInBackground() throws Exception {
                registrationClient = new SSLClient();
                return registrationClient.createUser(username, new String(password),
                        question1.id(), new String(answer1),
                        question2.id(), new String(answer2));
            }

            @Override
            protected void done() {
                hideProgress();
                try {
                    ErrorCode result = get();
                    switch (result) {
                        case SUCCESS -> {
                            usernameField.setText(username);
                            passwordField.setText("");
                            status("Account created. Enter its password and connect.");
                        }
                        case WEAK_PASSWORD -> status("Weak password: "
                                + PasswordPolicy.requirementsDescription());
                        case USERNAME_EXISTS -> status("That username is already in use.");
                        case INVALID_USERNAME -> status("Invalid username. "
                                + "Use 3-32 letters, digits, '.', '_', or '-'.");
                        default -> status("Account creation failed: " + result);
                    }
                } catch (Exception exception) {
                    status("Account creation failed: " + exceptionMessage(exception));
                } finally {
                    java.util.Arrays.fill(password, '\0');
                    java.util.Arrays.fill(confirmation, '\0');
                    java.util.Arrays.fill(answer1, '\0');
                    java.util.Arrays.fill(answer2, '\0');
                    if (registrationClient != null) {
                        try {
                            registrationClient.close();
                        } catch (IOException ignored) {
                        }
                    }
                    setButtonsEnabled(true);
                }
            }
        }.execute();
    }

    /** Starts password recovery after the user selects a local destination for the encrypted export. */
    private void resetPassword() {
        if (client != null) {
            status("Log out before resetting the password.");
            return;
        }
        String suggestedUsername = usernameField.getText().trim();
        String username = JOptionPane.showInputDialog(this, "Username:",
                suggestedUsername.isEmpty() ? "" : suggestedUsername);
        if (username == null || username.isBlank()) {
            return;
        }
        username = username.trim();
        String resetUsername = username;

        setButtonsEnabled(false);
        showProgress("Loading security question...");
        status("Loading a security question...");
        new SwingWorker<Result<Integer>, Void>() {
            @Override
            protected Result<Integer> doInBackground() throws Exception {
                try (SSLClient resetClient = new SSLClient()) {
                    return resetClient.getPasswordResetQuestion(resetUsername);
                }
            }

            @Override
            protected void done() {
                hideProgress();
                setButtonsEnabled(true);
                try {
                    Result<Integer> question = get();
                    if (question.errorCode() == ErrorCode.PASSWORD_RESET_NOT_CONFIGURED) {
                        status("Password reset is unavailable because this account has no security questions.");
                    } else if (question.errorCode() != ErrorCode.SUCCESS) {
                        status("Could not load a security question: " + question.errorCode());
                    } else {
                        promptPasswordReset(resetUsername, question.data());
                    }
                } catch (Exception exception) {
                    status("Could not load a security question: " + exceptionMessage(exception));
                }
            }
        }.execute();
    }

    private void promptPasswordReset(String username, int questionId) {
        JPasswordField answerField = new JPasswordField(20);
        JPasswordField newPasswordField = new JPasswordField(20);
        JPasswordField confirmPasswordField = new JPasswordField(20);
        JPanel panel = new JPanel(new GridLayout(0, 1, 4, 4));
        panel.add(new JLabel(SecurityQuestions.question(questionId)));
        panel.add(answerField);
        panel.add(new JLabel("New password:"));
        panel.add(newPasswordField);
        panel.add(new JLabel("Confirm new password:"));
        panel.add(confirmPasswordField);
        panel.add(new JLabel(PasswordPolicy.requirementsDescription()));

        int answerResult = JOptionPane.showConfirmDialog(this, panel, "Reset Password",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (answerResult != JOptionPane.OK_OPTION) {
            answerField.setText("");
            newPasswordField.setText("");
            confirmPasswordField.setText("");
            return;
        }

        char[] securityAnswer = answerField.getPassword();
        char[] newPassword = newPasswordField.getPassword();
        char[] confirmation = confirmPasswordField.getPassword();
        answerField.setText("");
        newPasswordField.setText("");
        confirmPasswordField.setText("");

        if (securityAnswer.length == 0) {
            clearPasswordResetInputs(securityAnswer, newPassword, confirmation);
            status("Enter the answer to the security question.");
            return;
        }
        if (!java.util.Arrays.equals(newPassword, confirmation)) {
            clearPasswordResetInputs(securityAnswer, newPassword, confirmation);
            status("The new passwords do not match.");
            return;
        }
        try {
            PasswordPolicy.validate(new String(newPassword));
        } catch (IllegalArgumentException exception) {
            clearPasswordResetInputs(securityAnswer, newPassword, confirmation);
            status(exception.getMessage());
            return;
        }
        java.util.Arrays.fill(confirmation, '\0');

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save Encrypted Vault Export");
        chooser.setSelectedFile(new File(username + "-JavaVault-export.zip"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            clearPasswordResetInputs(securityAnswer, newPassword, confirmation);
            return;
        }
        File selectedFile = chooser.getSelectedFile();
        String fileName = selectedFile.getName();
        if (!fileName.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            selectedFile = new File(selectedFile.getParentFile(), fileName + ".zip");
        }
        Path archivePath = selectedFile.toPath();
        if (Files.exists(archivePath)
                && JOptionPane.showConfirmDialog(this, "Replace the existing archive?",
                        "Confirm Export", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) {
            clearPasswordResetInputs(securityAnswer, newPassword, confirmation);
            return;
        }
        int resetConfirmation = JOptionPane.showConfirmDialog(this,
                "After the ZIP is saved, the server Vault will be cleared. Its files remain "
                        + "encrypted with the password in use before this reset; the new password "
                        + "will not decrypt them. Continue?",
                "Confirm Password Reset", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
        if (resetConfirmation != JOptionPane.YES_OPTION) {
            clearPasswordResetInputs(securityAnswer, newPassword, confirmation);
            return;
        }

        setButtonsEnabled(false);
        showProgress("Exporting Vault and resetting password...");
        status("Creating the encrypted export and resetting the password...");
        new SwingWorker<ErrorCode, Void>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                try (SSLClient resetClient = new SSLClient()) {
                    return resetClient.resetPassword(username, questionId,
                            new String(securityAnswer), new String(newPassword), archivePath);
                }
            }

            @Override
            protected void done() {
                hideProgress();
                clearPasswordResetInputs(securityAnswer, newPassword, confirmation);
                setButtonsEnabled(true);
                try {
                    ErrorCode result = get();
                    if (result == ErrorCode.SUCCESS) {
                        usernameField.setText(username);
                        passwordField.setText("");
                        status("Password reset. Your encrypted Vault export was saved to "
                                + archivePath + ", and the server Vault was cleared.");
                    } else if (result == ErrorCode.AUTHENTICATION_FAILED) {
                        status("Password reset failed: the security answer is incorrect.");
                    } else if (result == ErrorCode.ACCOUNT_LOCKED) {
                        status("Password reset failed: too many incorrect answers; try again in 5 minutes.");
                    } else if (result == ErrorCode.WEAK_PASSWORD) {
                        status("Password reset failed: " + PasswordPolicy.requirementsDescription());
                    } else {
                        status("Password reset failed: " + result
                                + ". The ZIP may have been saved; verify it before retrying.");
                    }
                } catch (Exception exception) {
                    status("Password reset failed: " + exceptionMessage(exception)
                            + ". Check whether the ZIP was created before retrying.");
                }
            }
        }.execute();
    }

    private static void clearPasswordResetInputs(
            char[] securityAnswer, char[] newPassword, char[] confirmation) {
        java.util.Arrays.fill(securityAnswer, '\0');
        java.util.Arrays.fill(newPassword, '\0');
        java.util.Arrays.fill(confirmation, '\0');
    }

    private JComboBox<SecurityQuestionOption> createSecurityQuestionSelector() {
        SecurityQuestionOption[] options = SecurityQuestions.all().entrySet().stream()
                .sorted(java.util.Map.Entry.comparingByKey())
                .map(entry -> new SecurityQuestionOption(entry.getKey(), entry.getValue()))
                .toArray(SecurityQuestionOption[]::new);
        return new JComboBox<>(options);
    }

    private record SecurityQuestionOption(int id, String label) {
        @Override
        public String toString() {
            return label;
        }
    }
}
