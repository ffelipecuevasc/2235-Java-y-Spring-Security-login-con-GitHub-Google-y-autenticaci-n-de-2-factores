package br.com.forum_hub.controller;

import br.com.forum_hub.domain.autenticacion.DatosLogin;
import br.com.forum_hub.domain.autenticacion.DatosRefreshToken;
import br.com.forum_hub.domain.autenticacion.DatosToken;
import br.com.forum_hub.domain.autenticacion.TokenService;
import br.com.forum_hub.domain.usuario.Usuario;
import br.com.forum_hub.domain.usuario.UsuarioRepository;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AutenticacionController {

    private final AuthenticationManager authenticationManager;
    private final TokenService tokenService;
    private final UsuarioRepository usuarioRepository;

    public AutenticacionController(AuthenticationManager authenticationManager, TokenService tokenService, UsuarioRepository usuarioRepository) {
        this.authenticationManager = authenticationManager;
        this.tokenService = tokenService;
        this.usuarioRepository = usuarioRepository;
    }

    @PostMapping("/login")
    public ResponseEntity<DatosToken> efectuarLogin(@Valid @RequestBody DatosLogin datos){
        var autenticationToken = new UsernamePasswordAuthenticationToken(datos.email(), datos.contrasena());
        var authentication = authenticationManager.authenticate(autenticationToken);

        String tokenAcceso = tokenService.generarToken((Usuario) authentication.getPrincipal());
        String refreshToken = tokenService.generarRefreshToken((Usuario) authentication.getPrincipal());

        return ResponseEntity.ok(new DatosToken(tokenAcceso, refreshToken));
    }

    @PostMapping("/actualizar-token")
    public ResponseEntity<DatosToken> actualizarToken(@Valid @RequestBody DatosRefreshToken datos){
        var refreshToken = datos.refreshToken();
        Long idUsuario = Long.valueOf(tokenService.verificarToken(refreshToken));
        var usuario = usuarioRepository.findById(idUsuario).orElseThrow();

        String tokenAcceso = tokenService.generarToken(usuario);
        String tokenActualizacion = tokenService.generarRefreshToken(usuario);

        return ResponseEntity.ok(new DatosToken(tokenAcceso, tokenActualizacion));
    }
}