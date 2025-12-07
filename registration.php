<?php
// registration.php

$name = "";
$email = "";
$successMessage = "";
$generalError = "";

$errors = [
    "name" => "",
    "email" => "",
    "password" => "",
    "confirm_password" => ""
];

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $name = trim($_POST["name"] ?? "");
    $email = trim($_POST["email"] ?? "");
    $password = $_POST["password"] ?? "";
    $confirmPassword = $_POST["confirm_password"] ?? "";

    // --- VALIDATION ---

    if ($name === "") {
        $errors["name"] = "Name is required.";
    }

    if ($email === "") {
        $errors["email"] = "Email is required.";
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors["email"] = "Please enter a valid email address.";
    }

    if ($password === "") {
        $errors["password"] = "Password is required.";
    } else {
        // min 8 chars, at least 1 letter, 1 number, 1 special char
        $passwordPattern = "/^(?=.*[A-Za-z])(?=.*\d)(?=.*[@$!%*#?&]).{8,}$/";
        if (!preg_match($passwordPattern, $password)) {
            $errors["password"] = "Password must be 8+ chars and include a letter, a number, and a special character.";
        }
    }

    if ($confirmPassword === "") {
        $errors["confirm_password"] = "Please confirm your password.";
    } elseif ($password !== $confirmPassword) {
        $errors["confirm_password"] = "Passwords do not match.";
    }

    // Any error?
    $hasErrors = false;
    foreach ($errors as $err) {
        if ($err !== "") {
            $hasErrors = true;
            break;
        }
    }

    if (!$hasErrors) {
        $filePath = __DIR__ . "/users.json";

        if (!file_exists($filePath)) {
            if (file_put_contents($filePath, json_encode([])) === false) {
                $generalError = "Failed to create users.json file.";
            }
        }

        if ($generalError === "") {
            $jsonData = @file_get_contents($filePath);
            if ($jsonData === false) {
                $generalError = "Error reading users.json file.";
            } else {
                $usersArray = json_decode($jsonData, true);
                if (!is_array($usersArray)) {
                    $usersArray = [];
                }

                $hashedPassword = password_hash($password, PASSWORD_DEFAULT);

                $newUser = [
                    "name" => $name,
                    "email" => $email,
                    "password" => $hashedPassword,
                    "registered_at" => date("Y-m-d H:i:s")
                ];

                $usersArray[] = $newUser;

                if (file_put_contents($filePath, json_encode($usersArray, JSON_PRETTY_PRINT), LOCK_EX) === false) {
                    $generalError = "Error writing to users.json file.";
                } else {
                    // clear inputs
                    $name = "";
                    $email = "";
                    $successMessage = "Registration successful!";
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>User Registration</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>

<div class="page-wrapper">
    <div class="card">
        <h1>Register Here</h1>

        <?php if ($generalError): ?>
            <div class="alert error"><?php echo htmlspecialchars($generalError); ?></div>
        <?php endif; ?>

        <form method="post" action="">
            <div class="form-group">
                <label for="name">Name:</label>
                <input
                    type="text"
                    id="name"
                    name="name"
                    value="<?php echo htmlspecialchars($name); ?>"
                    required
                >
                <?php if ($errors["name"]): ?>
                    <div class="field-error"><?php echo htmlspecialchars($errors["name"]); ?></div>
                <?php endif; ?>
            </div>

            <div class="form-group">
                <label for="email">Email:</label>
                <input
                    type="email"
                    id="email"
                    name="email"
                    value="<?php echo htmlspecialchars($email); ?>"
                    required
                >
                <?php if ($errors["email"]): ?>
                    <div class="field-error"><?php echo htmlspecialchars($errors["email"]); ?></div>
                <?php endif; ?>
            </div>

            <div class="form-group">
                <label for="password">Password:</label>
                <input
                    type="password"
                    id="password"
                    name="password"
                    required
                >
                <small class="hint">
                    Min 8 chars, include a letter, a number, and a special character.
                </small>
                <?php if ($errors["password"]): ?>
                    <div class="field-error"><?php echo htmlspecialchars($errors["password"]); ?></div>
                <?php endif; ?>
            </div>

            <div class="form-group">
                <label for="confirm_password">Confirm Password:</label>
                <input
                    type="password"
                    id="confirm_password"
                    name="confirm_password"
                    required
                >
                <?php if ($errors["confirm_password"]): ?>
                    <div class="field-error"><?php echo htmlspecialchars($errors["confirm_password"]); ?></div>
                <?php endif; ?>
            </div>

            <button type="submit" class="btn-primary">Register</button>
        </form>
    </div>
</div>

<!-- JS alerts for the task requirement -->
<?php if ($successMessage): ?>
<script>
    alert("<?php echo addslashes($successMessage); ?>");
</script>
<?php endif; ?>

<?php
// show a popup if password-related errors exist
$passwordErrorMsg = $errors["password"] ?: $errors["confirm_password"];
if ($passwordErrorMsg !== ""): ?>
<script>
    alert("<?php echo addslashes($passwordErrorMsg); ?>");
</script>
<?php endif; ?>

</body>
</html>


