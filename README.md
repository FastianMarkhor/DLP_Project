# Hash-Based Data Loss Prevention (DLP)

**Topic:** Merkle Tree File Integrity and Block-Level Fingerprinting (SHA-256) **Course:** CS-3002 Information Security – Term Project

## Project Overview

This project is a simple Data Loss Prevention (DLP) system that helps protect important company source code from being shared or copied without permission.

The system uses a local file monitoring agent that keeps checking a staging folder for outgoing files. Whenever someone places a file in that folder, the system checks whether it contains any content from the protected files stored in the blacklist.

It can detect both exact copies and files that have been slightly changed, such as adding comments, removing lines, or making small edits.

If a file matches the blacklist, it is blocked and moved to the quarantine folder. Otherwise, it is allowed and moved to the outbox folder.

## Why Did We Use Merkle Trees?

A normal SHA-256 hash checks the complete file. Even a small change, like adding one comment, produces a completely different hash. This makes it difficult to detect files that have only been slightly modified.

To solve this problem, we used Merkle Trees with content-defined chunking.

Instead of checking the whole file as one piece, our system divides it into smaller chunks and generates a hash for each chunk. These hashes are then used to build a Merkle Tree.

Our system uses two types of matching:

- **Root Hash:** Used to identify an exact copy of a protected file.
- **Leaf Hashes:** Used to compare individual chunks and detect files that contain similar content, even if some changes have been made.

This makes it possible to detect files that have been renamed, reformatted, or slightly edited.

You can also check `tests/attack_demos.py` to see how our approach performs compared to a normal file hash.

## Project Structure

```text
dlp_project/
├── core/
│   ├── merkle.py        # Chunking and Merkle Tree implementation
│   └── blacklist.py     # Blacklist, HMAC keys and key management
├── agent/
│   └── watcher.py       # Monitors the staging folder
├── backend/
│   ├── app.py           # Flask backend and dashboard
│   └── templates/
│       └── dashboard.html
├── tests/
│   └── attack_demos.py  # Security testing and attack examples
├── staging_dir/         # Files waiting to be checked
├── outbox/              # Files allowed by the system
├── quarantine/          # Files blocked by the system
├── blacklist_data/      # Stores the key and blacklist
└── requirements.txt
```

## How to Run the Project

First, install the required libraries:

```bash
pip install -r requirements.txt
```

### Step 1: Start the Backend

Open the first terminal and run:

```bash
cd backend
python app.py
```

After starting the server, open the following address in your browser:

```text
http://localhost:5000
```

The dashboard will open and the system will automatically add two sample protected files to the blacklist.

### Step 2: Start the File Monitoring Agent

Open another terminal and run:

```bash
cd agent
python watcher.py
```

Now, place any file inside the `staging_dir` folder. The agent will automatically check it and decide whether to allow or block it.

### Two Ways to Test the System

**1. Using the Dashboard**

Open the dashboard and upload a file using the "Try the Gateway" option. The backend will check the file and display the result.

**2. Using the Local Agent**

Run `watcher.py` and place files directly inside the `staging_dir` folder. You can see the results in the terminal and on the dashboard.

This second method shows how the system would work when an employee tries to move a file out of the system.

## Security Testing

We have also included a separate testing file:

```bash
cd tests
python attack_demos.py
```

This file contains five different tests. Each test compares a normal hashing approach with our improved approach.

| # | Test | Purpose |
| --- | --- | --- |
| 1 | Append One Line | Checks whether the system detects a file after adding a new line. |
| 2 | Insert One Byte | Compares fixed-size chunking with content-defined chunking. |
| 3 | Timing Attack | Shows the difference between normal comparison and secure HMAC comparison. |
| 4 | Stolen Blacklist | Demonstrates why HMAC protection is useful if someone gets a copy of the blacklist. |
| 5 | Key Compromise | Shows how changing the HMAC key helps protect the system after a key compromise. |

The program displays the results of all five tests. These results can be used in the security analysis section of our project report.

## Deploying the Backend

Our project uses Flask for the backend and dashboard. It can be deployed on platforms such as Render, Railway, or Vercel.

Basic deployment steps:

1. Push the project to GitHub.
2. Create a new web service on the hosting platform.
3. Connect the GitHub repository.
4. Set the build command:

```bash
pip install -r requirements.txt
```

5. Set the start command:

```bash
python backend/app.py
```

The application already reads the port from the environment using:

```python
os.environ.get("PORT", 5000)
```

After deployment, the dashboard can be accessed through the provided hosting URL.

The deployed version mainly uses the browser upload feature (`/api/check`) for testing. The local agent is designed to monitor folders on a user's own computer, so it needs to run locally.

## HMAC Key Management

HMAC is used to protect the hashes stored in our blacklist. It helps prevent someone from using a stolen blacklist file to check protected files without knowing the secret key.

Our project handles the key in the following ways:

**1. Key Generation**

A new 256-bit key is generated using:

```python
blacklist.generate_key()
```

It uses `os.urandom(32)` to generate a random key.

**2. Key Storage**

The key is saved in:

```text
blacklist_data/hmac.key
```

It is stored on the trusted server and is not meant to be shared with other users.

For a real system, we would use environment variables or a cloud key management service instead of storing the key in a normal file.

**3. Key Usage**

The system uses HMAC tokens for blacklist matching. In the server-based version, matching is performed by the backend.

The local agent version also uses a copy of the key for offline checking. This is less secure because the key is available on the local machine.

**4. Key Rotation**

If the key is compromised, a new key can be generated using the `/api/rotate-key` endpoint.

The blacklist tokens are then generated again using the new key.

**5. Revocation**

A protected file can be removed from the blacklist using the DELETE endpoint:

```text
/api/blacklist/<label>
```

This removes the selected file's entries without affecting the other protected files.

## Threat Model

Our project is designed to detect and prevent unauthorized sharing of protected source code through the monitored staging folder.

### Threats We Considered

- An employee trying to copy protected source code into another location.
- Someone trying to bypass detection by renaming or slightly editing a protected file.
- An attacker getting a copy of the blacklist and trying to check files using it.
- An attacker getting access to an old HMAC key. Key rotation helps reduce this risk.

### Limitations of Our System

Our system does not protect against every possible way of stealing information. Some situations are outside the scope of this project:

- Encrypted files or archives containing protected source code.
- Hiding code inside images or other files using steganography.
- Taking screenshots or photos of protected code.
- Manually typing the source code somewhere else.
- An attacker who already has access to the actual HMAC key.
- Sharing files through channels that do not use the staging folder, such as clipboard or screen sharing.

Our project mainly focuses on file-based data protection rather than providing complete protection against every type of data leakage.

## Known Limitations

There are a few areas where our project can be improved in the future:

- **Folder Monitoring:** Our agent uses polling to check the staging folder. A library such as Watchdog could be used to detect file changes more efficiently.
- **Event Storage:** The backend currently stores dashboard events in memory. These events are lost when the server restarts. A database could be added to store them permanently.
- **Chunking Algorithm:** Our content-defined chunking is based on the FastCDC concept, using a rolling hash with minimum and maximum chunk sizes. It is a simplified implementation for learning purposes and is not an exact implementation of the original FastCDC algorithm.

These improvements could make the system more suitable for real-world use.
