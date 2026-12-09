// Example only: replace with your application's reviewed policy, then sign.
permit (
    principal == Agent::"agent",
    action == Action::"send_email",
    resource == Resource::"send_email"
) when {
    context.recipient == "alice@example.com"
};
