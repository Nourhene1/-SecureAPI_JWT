using Microsoft.AspNetCore.Mvc;
using SecureAPI_JWT.Models;
using SecureAPI_JWT.Services;

[Route("api/[controller]")]
[ApiController]
public class AuthController : ControllerBase
{
    private readonly IAuthService _authService;

    public AuthController(IAuthService authService)
    {
        _authService = authService;
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterModel model)
    {
        if (!ModelState.IsValid)
            return BadRequest(ModelState);

        var result = await _authService.RegisterAsync(model);

        if (!result.IsAuthenticated)
            return BadRequest(result.Message);

        return Ok(result);
    }

    [HttpPost("token")]
    public async Task<IActionResult> GetToken([FromBody] TokenRequestModel model)
    {
        if (!ModelState.IsValid)
            return BadRequest(ModelState);

        var result = await _authService.GetTokenAsync(model);

        if (!result.IsAuthenticated)
            return BadRequest(result.Message);

        return Ok(result);
    }

    [HttpPost("addRole")]
    public async Task<IActionResult> AddRole([FromBody] AddRoleModel model)
    {
        var result = await _authService.AddRoleAsync(model);
        if (result.Any())
            return BadRequest(result);

        return Ok("Role added successfully");
    }
}
