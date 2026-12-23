package cl.ejemplo;

import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

public class Seguridad {
    @Bean
    SecurityFilterChain filtro(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a
                .requestMatchers("/publico/**", "/salud").permitAll()
                .anyRequest().authenticated());
        return http.build();
    }
}
