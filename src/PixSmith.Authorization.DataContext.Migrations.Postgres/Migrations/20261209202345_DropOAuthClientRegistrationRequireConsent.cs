using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PixSmith.Authorization.DataContext.Migrations.Postgres.Migrations
{
    /// <inheritdoc />
    public partial class DropOAuthClientRegistrationRequireConsent : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // CR-23. The warning this was scaffolded with ("may result in the loss of data") is
            // true of the column and false of anything that depended on it: nothing ever read
            // RequireConsent. The OAuthClientRegistrations table is written by
            // /api/admin/clients and never reaches OpenIddict, so the flag could not make the
            // authorization endpoint ask anybody anything. Consent now lives on the OpenIddict
            // application as ConsentType, which is the record the server actually reads.
            migrationBuilder.DropColumn(
                name: "RequireConsent",
                table: "OAuthClientRegistrations");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "RequireConsent",
                table: "OAuthClientRegistrations",
                type: "boolean",
                nullable: false,
                defaultValue: false);
        }
    }
}
