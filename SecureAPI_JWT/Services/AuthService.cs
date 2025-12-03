using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SecureAPI_JWT.Helpers;
using SecureAPI_JWT.Models;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace SecureAPI_JWT.Services
{
    public class AuthService : IAuthService
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly RoleManager<IdentityRole> _roleManager;
        private readonly JWT _jwtSettings;

        public AuthService(UserManager<ApplicationUser> userManager,
                           RoleManager<IdentityRole> roleManager,
                           IOptions<JWT> jwtSettings)
        {
            _userManager = userManager;
            _roleManager = roleManager;
            _jwtSettings = jwtSettings.Value;
        }

        /* ================= REGISTER ================= */
        public async Task<AuthModel> RegisterAsync(RegisterModel model)
        {
            // 📌 Vérifier si email ou username déjà pris
            if (await _userManager.FindByEmailAsync(model.Email) != null)
                return new AuthModel { Message = "❌ Email déjà utilisé !" };

            if (await _userManager.FindByNameAsync(model.Username) != null)
                return new AuthModel { Message = "❌ Nom d'utilisateur déjà pris !" };

            // 📌 Création de l'utilisateur
            var user = new ApplicationUser
            {
                FirstName = model.FirstName,
                LastName = model.LastName,
                UserName = model.Username,
                Email = model.Email
            };

            var result = await _userManager.CreateAsync(user, model.Password);

            if (!result.Succeeded)
            {
                string errors = string.Join(" | ", result.Errors.Select(e => e.Description));
                return new AuthModel { Message = $"❌ Erreurs lors de création : {errors}" };
            }

            // 📌 Par défaut, donner Rôle "User"
            if (!await _roleManager.RoleExistsAsync("User"))
                await _roleManager.CreateAsync(new IdentityRole("User"));

            await _userManager.AddToRoleAsync(user, "User");

            // 📌 Générer Token
            var token = await CreateJwtToken(user);

            return new AuthModel
            {
                Email = user.Email,
                Username = user.UserName,
                Roles = new List<string> { "User" },
                IsAuthenticated = true,
                Token = new JwtSecurityTokenHandler().WriteToken(token),
                ExpiresOn = token.ValidTo,
                Message = "✔ Inscription réussie",


            };
        }

        /* ================= LOGIN ================= */
        public async Task<AuthModel> GetTokenAsync(TokenRequestModel model)
        {
            var auth = new AuthModel();

            // 📌 Retrouver l'utilisateur via Email
            var user = await _userManager.FindByEmailAsync(model.Email);
            if (user == null || !await _userManager.CheckPasswordAsync(user, model.Password))
            {
                auth.Message = "❌ Email ou mot de passe incorrect !";
                return auth;
            }

            // 📌 Générer Token si authentifié
            var token = await CreateJwtToken(user);
            var roles = await _userManager.GetRolesAsync(user);

            auth.Email = user.Email;
            auth.Username = user.UserName;
            auth.Roles = roles.ToList();
            auth.IsAuthenticated = true;
            auth.Token = new JwtSecurityTokenHandler().WriteToken(token);
            auth.ExpiresOn = token.ValidTo;
            auth.Message = "✔ Connexion réussie";
            return auth;
        }

        /* ================= ADD ROLE ================= */
        public async Task<List<string>> AddRoleAsync(AddRoleModel model)
        {
            var errors = new List<string>();

            var user = await _userManager.FindByIdAsync(model.UserId);
            if (user == null)
            {
                errors.Add("❌ Utilisateur introuvable.");
                return errors;
            }

            if (!await _roleManager.RoleExistsAsync(model.Role))
                await _roleManager.CreateAsync(new IdentityRole(model.Role));

            if (await _userManager.IsInRoleAsync(user, model.Role))
            {
                errors.Add("⚠️ L'utilisateur possède déjà ce rôle.");
                return errors;
            }

            var result = await _userManager.AddToRoleAsync(user, model.Role);
            if (!result.Succeeded)
                errors.AddRange(result.Errors.Select(e => e.Description));

            return errors;
        }

        /* =============== TOKEN CREATION =============== */
        private async Task<JwtSecurityToken> CreateJwtToken(ApplicationUser user)
        {
            var userClaims = await _userManager.GetClaimsAsync(user);
            var roles = await _userManager.GetRolesAsync(user);

            var roleClaims = roles.Select(r => new Claim("role", r));

            var claims = new List<Claim>
            {
                new Claim(JwtRegisteredClaimNames.Sub, user.UserName),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
                new Claim(JwtRegisteredClaimNames.Email, user.Email),
                new Claim("uid", user.Id)
            }
            .Union(userClaims)
            .Union(roleClaims);

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwtSettings.Key));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            return new JwtSecurityToken(
                issuer: _jwtSettings.Issuer,
                audience: _jwtSettings.Audience,
                claims: claims,
                expires: DateTime.Now.AddDays(_jwtSettings.DurationInDays),
                signingCredentials: creds
            );
        }
    }
}
