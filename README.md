Faculty of Electrical Engineering, University of Banja Luka <br>
Department of Computer Engineering and Informatics<br>
Cryptography and Computer Security<br>
Project Assignment

## Assignment

Develop an application that simulates the operation of simple cryptographic algorithms. At least the following algorithms must be supported: Rail Fence, Myszkowski, and Playfair. The simulation involves encrypting arbitrary user-provided text. Decryption is not required.

To use the application, a user must first register. During registration, the user enters a username and password, after which the application automatically issues a digital certificate and an RSA key pair for that user (the paths to the generated certificate and key must be displayed). Ensure that the certificate information is associated with the corresponding user information. All user information required for the certificate must also be provided during registration. The generated certificate and private key must be adequately protected.

Users authenticate to the system in two steps. In the first step, they must provide their digital certificate, and in the second step, their username and password. After successful authentication, the user is presented with a list of available encryption algorithms. The user selects an algorithm and then enters the text to be encrypted (up to 100 characters), along with the encryption key.

After encryption, the ciphertext is displayed to the user. Additionally, the result of every simulation initiated by the user is stored in a text file in the following format:

`PLAINTEXT | ALGORITHM | KEY | CIPHERTEXT`

A separate history file is created for each user. Only the authenticated user may view the contents of their history file, and only through the application.

The confidentiality and integrity of these files must be protected against attempts to access them outside the application. The application must detect any unauthorized modification of a file and notify the corresponding user when they next log in.

The application assumes the existence of a Public Key Infrastructure (PKI). All certificates must be issued by a CA (Certificate Authority) established before the application begins operation. Assume that the CA certificate, CRL (Certificate Revocation List), certificates of all users, and the private key of the currently authenticated user are stored at arbitrary locations in the file system. Implementing key exchange mechanisms is not required.

Any details of the assignment that are not precisely specified may be implemented at the developer's discretion.

The use of any programming language and an appropriate cryptographic library for implementing cryptographic functions (e.g., Bouncy Castle) is permitted. The implementation of the user interface will not be evaluated. The application may be either console-based or graphical.
