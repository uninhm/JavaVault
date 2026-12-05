import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.io.IOException;
import java.util.List;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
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
    private final JTextField usernameField = new JTextField("testuser", 18);
    private final JPasswordField passwordField = new JPasswordField("changeit", 18);
    private final JButton connectButton = new JButton("Connect");
    private final JButton uploadButton = new JButton("Upload");
    private final JButton downloadButton = new JButton("Download");
    private final JButton deleteButton = new JButton("Delete");
    private final JButton refreshButton = new JButton("Refresh");
    private final DefaultListModel<String> fileListModel = new DefaultListModel<>();
    private final JList<String> fileList = new JList<>(fileListModel);
    private final JTextArea statusArea = new JTextArea(5, 40);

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

        fileList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        JPanel filesPanel = new JPanel(new BorderLayout(4, 4));
        filesPanel.setBorder(BorderFactory.createTitledBorder("Vault Files"));
        filesPanel.add(new JScrollPane(fileList), BorderLayout.CENTER);

        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        buttonPanel.add(uploadButton);
        buttonPanel.add(downloadButton);
        buttonPanel.add(deleteButton);
        buttonPanel.add(refreshButton);
        filesPanel.add(buttonPanel, BorderLayout.SOUTH);

        statusArea.setEditable(false);
        statusArea.setLineWrap(true);
        statusArea.setWrapStyleWord(true);
        JPanel statusPanel = new JPanel(new BorderLayout());
        statusPanel.setBorder(BorderFactory.createTitledBorder("Status"));
        statusPanel.add(new JScrollPane(statusArea), BorderLayout.CENTER);

        JPanel mainPanel = new JPanel(new BorderLayout(8, 8));
        mainPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        mainPanel.add(loginPanel, BorderLayout.NORTH);
        mainPanel.add(filesPanel, BorderLayout.CENTER);
        mainPanel.add(statusPanel, BorderLayout.SOUTH);

        setContentPane(mainPanel);
        setOperationsEnabled(false);

        connectButton.addActionListener(event -> connect());
        refreshButton.addActionListener(event -> refreshFiles());
        uploadButton.addActionListener(event -> uploadFile());
        downloadButton.addActionListener(event -> downloadFile());
        deleteButton.addActionListener(event -> deleteFile());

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
        deleteButton.setEnabled(enabled);
        refreshButton.setEnabled(enabled);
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
        setButtonsEnabled(false);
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
                try {
                    ErrorCode result = get();
                    if (result == ErrorCode.SUCCESS) {
                        client = newClient;
                        setOperationsEnabled(true);
                        status("Connected and authenticated as " + username + ".");
                        refreshFiles();
                    } else {
                        newClient.close();
                        status("Authentication failed: " + result);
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
                    setButtonsEnabled(true);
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
        status("Loading files...");

        new SwingWorker<Result<List<String>>, Void>() {
            @Override
            protected Result<List<String>> doInBackground() throws Exception {
                return client.listFiles();
            }

            @Override
            protected void done() {
                setOperationsEnabled(true);
                try {
                    Result<List<String>> result = get();
                    fileListModel.clear();
                    if (result.errorCode() == ErrorCode.SUCCESS) {
                        for (String fileName : result.data()) {
                            fileListModel.addElement(fileName);
                        }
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
        status("Uploading " + file.getName() + "...");

        new SwingWorker<ErrorCode, Void>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                return client.sendFile(file.getAbsolutePath());
            }

            @Override
            protected void done() {
                setOperationsEnabled(true);
                try {
                    ErrorCode result = get();
                    status(result == ErrorCode.SUCCESS
                            ? "Uploaded " + file.getName() + "."
                            : "Upload failed: " + result);
                    if (result == ErrorCode.SUCCESS) {
                        refreshFiles();
                    }
                } catch (Exception exception) {
                    status("Upload failed: " + exceptionMessage(exception));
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
        status("Downloading " + fileName + "...");

        new SwingWorker<ErrorCode, Void>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                return client.getFile(fileName, destination.getAbsolutePath());
            }

            @Override
            protected void done() {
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
        status("Deleting " + fileName + "...");

        new SwingWorker<ErrorCode, Void>() {
            @Override
            protected ErrorCode doInBackground() throws Exception {
                return client.deleteFile(fileName);
            }

            @Override
            protected void done() {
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

    /**
     * Enables or disables login controls.
     *
     * @param enabled true to enable login controls, false to disable them
     */
    private void setButtonsEnabled(boolean enabled) {
        connectButton.setEnabled(enabled);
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
}
