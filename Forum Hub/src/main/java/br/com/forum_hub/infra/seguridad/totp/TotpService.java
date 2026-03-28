package br.com.forum_hub.infra.seguridad.totp;

import br.com.forum_hub.domain.usuario.Usuario;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import org.springframework.stereotype.Service;

@Service
public class TotpService {

    public String generarSecreto(){
        var generadorSecreto = new DefaultSecretGenerator();
        return generadorSecreto.generate();
    }

    public String generarCodigoQrUrl(Usuario usuario){
        String issuer = "Forum%20Hub";
        return String.format("otpauth://totp/%s:%s?secret=%s&issuer=%s",
                issuer, usuario.getUsername(), usuario.getSecreto(), issuer);
    }
}
