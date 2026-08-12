import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { prisma } from "./lib.js";

const app = express();
app.use(cors());
app.use(express.json());

// 🔑 Chave secreta para assinar o Token (Em produção, vai para o arquivo .env)
const JWT_SECRET =
  process.env.JWT_SECRET || "sua_chave_secreta_super_segura_aqui";

// 🛡️ TRAVA DE SEGURANÇA (Middleware de Autenticação)
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res
      .status(401)
      .json({ error: "Acesso negado. Token não fornecido." });
  }

  try {
    const verified = jwt.verify(token, JWT_SECRET);
    req.user = verified;
    next();
  } catch (error) {
    return res.status(403).json({ error: "Token inválido ou expirado." });
  }
}

// ==========================================================================
// 1. ROTAS DE USUÁRIOS & AUTENTICAÇÃO
// ==========================================================================

// CADASTRO DE USUÁRIO
app.post("/users", async (req, res) => {
  const { name, email, phone, password, role, securityCode } = req.body;

  try {
    const userExists = await prisma.user.findUnique({ where: { email } });
    if (userExists) {
      return res.status(400).json({ error: "Este e-mail já está cadastrado." });
    }

    if (role === "PERSONAL") {
      const secretKey =
        req.body.personalSecretKey || req.body.adminKey || req.body.accessKey;

      if (secretKey !== process.env.PERSONAL_SECRET_KEY) {
        return res
          .status(400)
          .json({
            error:
              "Código de autorização inválido. Cadastro como Personal negado.",
          });
      }
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = await prisma.user.create({
      data: {
        name,
        email,
        phone,
        password: hashedPassword,
        role: role || "ALUNO",
      },
    });

    const { password: _, ...userWithoutPassword } = newUser;
    return res.status(201).json(userWithoutPassword);
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erro ao criar usuário." });
  }
});

// LOGIN
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) {
      return res.status(400).json({ error: "E-mail ou senha incorretos." });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(400).json({ error: "E-mail ou senha incorretos." });
    }

    const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, {
      expiresIn: "1d",
    });

    const { password: _, ...userWithoutPassword } = user;

    return res.status(200).json({
      message: "Login realizado com sucesso!",
      user: userWithoutPassword,
      token,
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erro ao realizar login." });
  }
});

// LISTAR USUÁRIOS
app.get("/users", async (req, res) => {
  try {
    const users = await prisma.user.findMany({
      select: {
        id: true,
        name: true,
        email: true,
        phone: true,
        role: true,
        createdAt: true,
        workouts: true,
        appointments: true,
      },
    });
    return res.status(200).json(users);
  } catch (error) {
    return res.status(500).json({ error: "Erro ao buscar usuários." });
  }
});

// DELETAR USUÁRIO (ROTA UNIFICADA SEM DUPLICIDADE)
app.delete("/users/:id", async (req, res) => {
  const { id } = req.params;
  const { authorizationToken } = req.body;

  const CHAVE_SECRETA_PERSONAL = process.env.PERSONAL_SECRET_KEY;
  const CHAVE_GERENTE_MASTER = process.env.GERENTE_MASTER_KEY;

  try {
    const userToDelete = await prisma.user.findUnique({ where: { id } });

    if (!userToDelete) {
      return res.status(404).json({ error: "Usuário não encontrado." });
    }

    if (userToDelete.role === "ALUNO") {
      const isPersonal = authorizationToken === CHAVE_SECRETA_PERSONAL;
      const isGerente = authorizationToken === CHAVE_GERENTE_MASTER;

      if (!isPersonal && !isGerente) {
        return res.status(401).json({
          error:
            "Acesso negado. Apenas Personals autorizados ou o Gerente podem deletar um Aluno.",
        });
      }
    }

    if (userToDelete.role === "PERSONAL") {
      const isGerente = authorizationToken === CHAVE_GERENTE_MASTER;

      if (!isGerente) {
        return res.status(401).json({
          error:
            "Acesso negado. Apenas o Gerente master pode deletar um Personal Trainer.",
        });
      }
    }

    // Limpeza em cascata no banco antes de apagar
    await prisma.appointment.deleteMany({ where: { userId: id } });
    await prisma.workout.deleteMany({ where: { userId: id } });
    await prisma.user.delete({ where: { id } });

    return res.status(200).json({
      message: `O cadastro de ${userToDelete.name} (${userToDelete.role}) foi removido com sucesso.`,
    });
  } catch (error) {
    console.error("Erro ao deletar usuário:", error);
    return res
      .status(500)
      .json({ error: "Erro interno ao processar a deleção do usuário." });
  }
});

// ==========================================================================
// 2. ROTAS DE AGENDAMENTOS (APPOINTMENTS)
// ==========================================================================

// CRIAR AGENDAMENTO
app.post("/appointments", async (req, res) => {
  const { userId, date, focus, workoutId } = req.body;

  try {
    const userExists = await prisma.user.findUnique({ where: { id: userId } });
    if (!userExists) {
      return res
        .status(404)
        .json({ error: "Aluno não encontrado para realizar o agendamento." });
    }

    const newAppointment = await prisma.appointment.create({
      data: {
        userId,
        date: new Date(date),
        focus,
        workoutId: workoutId || null,
        status: "PENDING",
      },
    });

    return res.status(201).json(newAppointment);
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erro ao criar agendamento." });
  }
});

// LISTAR AGENDAMENTOS
// Exemplo de como deve estar sua rota GET de agendamentos no backend/src/index.js:

app.get("/appointments", async (req, res) => {
  try {
    const { userId, includeHistory } = req.query;

    // Se includeHistory for 'true', traz tudo.
    // Se não for, ignora os cancelados.
    const whereCondition = {
      userId: userId,
    };

    if (includeHistory !== "true") {
      whereCondition.status = {
        not: "CANCELLED",
      };
    }

    const appointments = await prisma.appointment.findMany({
      where: whereCondition,
      orderBy: {
        date: "desc", // Histórico costuma ser melhor ordenado do mais recente para o mais antigo
      },
    });

    return res.json(appointments);
  } catch (error) {
    return res.status(500).json({ error: "Erro ao buscar agendamentos" });
  }
});

// ATUALIZAR AGENDAMENTO (GERAL)
app.patch("/appointments/:id", async (req, res) => {
  const { id } = req.params;
  const { date, focus, status, workoutId } = req.body;

  try {
    const updatedAppointment = await prisma.appointment.update({
      where: { id },
      data: {
        ...(date && { date: new Date(date) }),
        ...(focus && { focus }),
        ...(status && { status }),
        ...(workoutId !== undefined && { workoutId }),
      },
    });

    return res.status(200).json(updatedAppointment);
  } catch (error) {
    console.error(error);
    return res
      .status(404)
      .json({ error: "Agendamento não encontrado para atualização." });
  }
});

// CANCELAR AGENDAMENTO (ALTERA STATUS PARA CANCELLED)
app.patch("/appointments/:id/cancel", async (req, res) => {
  const { id } = req.params;

  try {
    const updatedAppointment = await prisma.appointment.update({
      where: { id },
      data: { status: "CANCELLED" },
    });

    return res.status(200).json({
      message: "Agendamento cancelado com sucesso.",
      appointment: updatedAppointment,
    });
  } catch (error) {
    console.error(error);
    return res
      .status(404)
      .json({ error: "Agendamento não encontrado para cancelamento." });
  }
});

// DELETAR AGENDAMENTO DO BANCO DE DADOS
app.delete("/appointments/:id", async (req, res) => {
  const { id } = req.params;

  try {
    await prisma.appointment.delete({ where: { id } });
    return res
      .status(200)
      .json({ message: "Agendamento removido do sistema." });
  } catch (error) {
    console.error(error);
    return res
      .status(404)
      .json({ error: "Agendamento não encontrado para exclusão." });
  }
});

// ==========================================================================
// 3. ROTAS DE TREINOS (WORKOUTS)
// ==========================================================================

// CRIAR TREINO
app.post("/workouts", async (req, res) => {
  const { userId, title, description } = req.body;

  try {
    const userExists = await prisma.user.findUnique({ where: { id: userId } });
    if (!userExists) {
      return res
        .status(404)
        .json({ error: "Aluno não encontrado para receber o treino." });
    }

    const newWorkout = await prisma.workout.create({
      data: {
        userId,
        title,
        description,
      },
    });

    return res.status(201).json(newWorkout);
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erro ao criar treino." });
  }
});

// ALTERNAR CONCLUÍDO/PENDENTE DO TREINO
app.patch("/workouts/:id/toggle", async (req, res) => {
  const { id } = req.params;

  try {
    const currentWorkout = await prisma.workout.findUnique({ where: { id } });

    if (!currentWorkout) {
      return res.status(404).json({ error: "Treino não encontrado." });
    }

    const updatedWorkout = await prisma.workout.update({
      where: { id },
      data: {
        completed: !currentWorkout.completed,
      },
    });

    return res.status(200).json(updatedWorkout);
  } catch (error) {
    console.error(error);
    return res
      .status(500)
      .json({ error: "Erro ao atualizar o status do treino." });
  }
});

// LISTAR TREINOS DE UM USUÁRIO (PROTEGIDA)
app.get("/workouts/:userId", authenticateToken, async (req, res) => {
  const { userId } = req.params;

  try {
    const workouts = await prisma.workout.findMany({
      where: { userId },
      orderBy: { createdAt: "desc" },
    });

    return res.status(200).json(workouts);
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Erro ao buscar treinos." });
  }
});

app.listen(3001, () => {
  console.log("🚀 Servidor rodando redondinho na porta 3001");
});
