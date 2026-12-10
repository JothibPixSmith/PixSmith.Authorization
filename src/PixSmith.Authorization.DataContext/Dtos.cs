namespace PixSmith.Authorization.DataContext;

// ─── Auth ──────────────────────────────────────────────────────────────────

public sealed record RegisterUserRequest(
	string Username,
	string Email,
	string Password,
	string ConfirmPassword,
	string? FirstName,
	string? LastName);

/// <summary>
/// The registration endpoint's response. Deliberately carries no information about the
/// account: it is returned identically whether a new user was created or the address already
/// belonged to someone, so the endpoint cannot be used to enumerate accounts.
/// </summary>
public sealed record RegistrationAcceptedDto(string Message);

public sealed record LoginRequest(
	string Email,
	string Password,
	bool RememberMe = false);

public sealed record ForgotPasswordRequest(string Email);

public sealed record ResetPasswordRequest(
	string Email,
	string Token,
	string NewPassword,
	string ConfirmNewPassword);

public sealed record ChangePasswordRequest(
	string CurrentPassword,
	string NewPassword,
	string ConfirmNewPassword);

// ─── Users ─────────────────────────────────────────────────────────────────

public sealed record UserDto(
	Guid Id,
	string Username,
	string Email,
	string? FirstName,
	string? LastName,
	string FullName,
	bool EmailConfirmed,
	bool TwoFactorEnabled,
	bool IsActive,
	bool IsLocked,
	DateTimeOffset CreatedAt,
	DateTimeOffset? LastLoginAt,
	string? ProfilePictureUrl,
	IReadOnlyList<string> Roles);

public sealed record UpdateUserProfileRequest(
	string? FirstName,
	string? LastName,
	string? PhoneNumber,
	string? ProfilePictureUrl);

public sealed record UserPagedResult(
	IReadOnlyList<UserDto> Items,
	int TotalCount,
	int Page,
	int PageSize)
{
	public int TotalPages => (int)Math.Ceiling((double)TotalCount / PageSize);
}

// ─── OAuth Clients ──────────────────────────────────────────────────────────

public sealed record OAuthClientDto(
	Guid Id,
	string ClientId,
	string DisplayName,
	string? Description,
	string ClientType,
	bool IsActive,
	bool RequirePkce,
	bool AllowOfflineAccess,
	int AccessTokenLifetimeSeconds,
	IReadOnlyList<string> RedirectUris,
	IReadOnlyList<string> AllowedScopes,
	IReadOnlyList<string> AllowedGrantTypes,
	DateTimeOffset CreatedAt);

public sealed record CreateOAuthClientRequest(
	string DisplayName,
	string? Description,
	string ClientType,
	IList<string> RedirectUris,
	IList<string> AllowedScopes,
	IList<string> AllowedGrantTypes,
	bool AllowOfflineAccess = true);

public sealed record CreateOAuthClientResponse(
	Guid Id,
	string ClientId,
	string ClientSecret,
	string DisplayName);

public sealed record UpdateOAuthClientRequest(
	string DisplayName,
	string? Description,
	bool AllowOfflineAccess,
	int AccessTokenLifetimeSeconds,
	int IdentityTokenLifetimeSeconds);

public sealed record AdminUpdateUserRequest(
	string Username,
	string Email,
	string? FirstName,
	string? LastName,
	bool EmailConfirmed);

public sealed record AdminResetPasswordRequest(string NewPassword);

public sealed record ClaimDto(string Type, string Value);
public sealed record AddClaimRequest(string Type, string Value);

// ─── Roles ─────────────────────────────────────────────────────────────────

public sealed record RoleDto(Guid Id, string Name);
public sealed record RoleRequest(string RoleName);
public sealed record CreateRoleRequest(string Name);
public sealed record UriRequest(string Uri);

// ─── Tenants ───────────────────────────────────────────────────────────────

public sealed record TenantDto(
	Guid Id,
	string Name,
	string Slug,
	string? Description,
	bool IsActive,
	DateTimeOffset CreatedAt);

public sealed record CreateTenantRequest(string Name, string? Description);
public sealed record UpdateTenantRequest(string Name, string? Description);

// ─── OpenIddict Applications ────────────────────────────────────────────────

public sealed record OidcAppDto(
    string ClientId,
    string? DisplayName,
    string ClientType,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> Permissions,
    IReadOnlyList<string> Requirements,
    IReadOnlyList<OidcAppSigningKeyDto> SigningKeys,
    /// <summary>
    /// True when the client may use the authorization code grant without PKCE. Only ever true
    /// for a conformance-test client on a server that allows it; see PkcePolicy.
    /// </summary>
    bool PkceExempt = false,
    /// <summary>
    /// How the user is asked to consent: explicit (ask once, remember), systematic (ask every
    /// time), implicit (never ask — first-party applications only), or external (consent is
    /// recorded elsewhere). Null means nothing was stored, which the authorization endpoint
    /// reads as explicit. See ConsentPolicy.
    /// </summary>
    string? ConsentType = null,
    /// <summary>
    /// The response modes this client may use. Null means no allowlist is stored and every
    /// server-supported mode is accepted — the state applications registered before CR-23 are
    /// in. See ResponseModePolicy.
    /// </summary>
    IReadOnlyList<string>? ResponseModes = null);

/// <summary>
/// A public signing key registered for client assertions. Only the identifying metadata is
/// returned — enough to confirm which key a deployment is using without shipping the whole
/// key set around.
/// </summary>
public sealed record OidcAppSigningKeyDto(string? Kid, string Kty, string? Alg, string? Use);

public sealed record CreateOidcAppRequest(
    string ClientId,
    string? ClientSecret,
    string? DisplayName,
    string ClientType,
    List<string> RedirectUris,
    List<string> PostLogoutRedirectUris,
    List<string> Scopes,
    List<string> GrantTypes,
    /// <summary>
    /// Raw JWKS JSON for client-assertion (private_key_jwt) authentication — public keys only.
    /// A confidential client needs either this or a ClientSecret; supplying this instead is
    /// what removes the shared secret from config files and deployment pipelines entirely.
    /// </summary>
    string? JsonWebKeySet = null,
    /// <summary>
    /// Lets this client use the authorization code grant without PKCE. Refused unless
    /// Security:AllowPkceExemptClients is true (never in Production), and only for a
    /// confidential authorization-code client. For conformance-test runs; delete it afterwards.
    /// </summary>
    bool PkceExempt = false,
    /// <summary>
    /// Grants the introspection endpoint, letting this client ask the server about *other*
    /// clients' tokens. That is a resource server's need, not an ordinary client's, so it is
    /// opt-in and only for confidential clients — introspection authenticates the caller.
    /// Revocation is granted unconditionally and needs no flag.
    /// </summary>
        bool AllowIntrospection = false,
    /// <summary>
    /// How the user is asked to consent to this application (ASVS 5.0 10.7.1). Omitted means
    /// 'explicit': asked once, then remembered. 'systematic' asks on every authorization
    /// request; 'implicit' never asks and is for first-party applications only — it is audited
    /// and named in the startup log when the client is also public, since a public client
    /// cannot prove which application it is. 'external' means consent is recorded outside this
    /// server, so a request with nothing stored is refused rather than prompted. See
    /// ConsentPolicy.
    /// </summary>
    string? ConsentType = null,
    /// <summary>
    /// The response modes this client may use, e.g. ["query"] (ASVS 5.0 10.4.12). Omitted
    /// means ["query"], the code flow's own default — so the other modes stop being available
    /// by accident rather than a working client being narrowed. An empty array is read the
    /// same way: a client allowed no mode could never sign anybody in, which is far more
    /// likely to be an accident than a request. See ResponseModePolicy.
    /// </summary>
    List<string>? ResponseModes = null);

public sealed record UpdateOidcAppRequest(
    string? DisplayName,
    List<string> RedirectUris,
    List<string> PostLogoutRedirectUris,
    List<string> Scopes,
    List<string> GrantTypes,
    /// <summary>
    /// Raw JWKS JSON. Null leaves the registered key set untouched; a value replaces it
    /// wholesale. Unlike the client secret this really can be read back, so "keep what is
    /// there" is honestly implementable here.
    /// </summary>
    string? JsonWebKeySet = null,
    /// <summary>
    /// Same rules as on create. Omitting it clears an existing exemption: an edit should never
    /// keep a client free of PKCE by accident.
    /// </summary>
    bool PkceExempt = false,
    /// <summary>
    /// Same rules as on create, and likewise not "keep what is there": an update that omits it
    /// withdraws introspection. Losing that authority by accident is safe; keeping it is not.
    /// </summary>
        bool AllowIntrospection = false,
    /// <summary>
    /// Same values as on create, and likewise not "keep what is there": an update that omits
    /// it puts consent back to 'explicit'. Omission moves towards asking the user, never away
    /// from it, which is the safe direction to drift in.
    /// </summary>
    string? ConsentType = null,
    /// <summary>
    /// Same as on create, with the same omission rule: leaving it out narrows the client back
    /// to ["query"] rather than keeping a wider allowlist nobody restated.
    /// </summary>
    List<string>? ResponseModes = null);

// ─── Admin Dashboard ───────────────────────────────────────────────────────

public sealed record DashboardStatsDto(
	int TotalUsers,
	int ActiveUsers,
	int LockedUsers,
	int TotalClients,
	int ActiveClients,
	IReadOnlyList<RecentLoginDto> RecentLogins);

public sealed record RecentLoginDto(
	string Username,
	string Email,
	DateTimeOffset LoginAt);

// ─── Tenant Access: memberships and application subscriptions ───────────────
// See docs/MULTI-TENANCY.md. Access to an application is derived — a member may use
// an app when their company subscribes to it — so these two shapes together describe
// everything a user is permitted to reach.

public sealed record TenantMemberDto(
    Guid MembershipId,
    Guid UserId,
    string Username,
    string Email,
    bool IsActive,
    IReadOnlyList<string> Roles,
    IReadOnlyDictionary<string, IReadOnlyList<string>> ApplicationRoles,
    DateTimeOffset CreatedAt,
    /// <summary>
    /// Applications this member is individually barred from, overriding the company's
    /// subscription. Keyed by client id; the value is an administrative note.
    /// </summary>
    IReadOnlyDictionary<string, string?> DeniedApplications);

/// <summary>Bar or restore one member's access to one application.</summary>
public sealed record SetMemberApplicationAccessRequest(bool IsDenied, string? Reason);

/// <summary>One company a user belongs to — the data behind a company picker.</summary>
public sealed record UserMembershipDto(
    Guid MembershipId,
    Guid TenantId,
    string TenantName,
    string TenantSlug,
    bool TenantIsActive,
    bool IsActive,
    IReadOnlyList<string> Roles);

/// <summary>Invite an existing account into a company by email address.</summary>
public sealed record InviteMemberRequest(string Email, List<string> Roles);

public sealed record AddTenantMemberRequest(
    Guid UserId,
    List<string> Roles);

public sealed record UpdateTenantMemberRequest(
    bool IsActive,
    List<string> Roles,
    Dictionary<string, List<string>> ApplicationRoles);

public sealed record TenantApplicationDto(
    Guid Id,
    Guid TenantId,
    string ClientId,
    string? DisplayName,
    bool IsActive,
    DateTimeOffset CreatedAt);

public sealed record AddTenantApplicationRequest(string ClientId);

public sealed record UpdateTenantApplicationRequest(bool IsActive);

// ─── OIDC client secret rotation ────────────────────────────────────────────
// Rotation is a separate operation from updating an application on purpose. Editing a
// redirect URI must never be one forgotten field away from invalidating the credentials
// every deployed copy of that client is using.
//
// OpenIddict stores a single ClientSecret per application — there is no list and no overlap
// window — so rotation is always a hard cutover for everything sharing that client id. The
// mitigation is registration shape, not code: one client per deployment, and client
// assertions (JsonWebKeySet) instead of a shared secret where compromise would matter.
// See INTEGRATION.md, "Register one client per deployment".

/// <summary>Omit the secret to have a cryptographically random one generated.</summary>
public sealed record RotateClientSecretRequest(string? ClientSecret);

/// <summary>
/// Returned once, and only once. OpenIddict stores the secret hashed and will not hand it
/// back, so a caller that loses this value has to rotate again.
/// </summary>
public sealed record RotateClientSecretResponse(string ClientId, string ClientSecret);

// ─── OIDC scopes ────────────────────────────────────────────────────────────
// A scope's resources become the `aud` of every token granted it. Managed at runtime
// rather than seeded, so onboarding an application needs no redeploy.

public sealed record OidcScopeDto(
    string Name,
    string? DisplayName,
    string? Description,
    IReadOnlyList<string> Resources);

public sealed record CreateOidcScopeRequest(
    string Name,
    string? DisplayName,
    string? Description,
    List<string> Resources);

public sealed record UpdateOidcScopeRequest(
    string? DisplayName,
    string? Description,
    List<string> Resources);
