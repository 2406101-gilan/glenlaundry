
"use server";

import { prisma } from "@/lib/prisma";
import bcrypt from "bcryptjs";
import { redirect } from "next/navigation";
import { cookies } from "next/headers";

export async function registerAction(
    prevState: { error?: string } | undefined,
    formData: FormData
) {
    const name = formData.get("name") as string;
    const email = formData.get("email") as string;
    const password = formData.get("password") as string;

    if (!name || !email || !password) {
        return { error: "Semua data harus diisi!" };
    }

    if (password.length < 6) {
        return { error: "Password minimal 6 karakter!" };
    }

    const existUser = await prisma.user.findUnique({
        where: { email }
    });

    if (existUser) {
        return {
            error: "Email sudah terdaftar di sistem silakan login"
        };
    }

    const hasPassword = await bcrypt.hash(password, 10);

    await prisma.user.create({
        data: { name, email, password: hasPassword }
    });

    redirect("/login");
}

export async function loginAction(
    prevState: { error?: string } | undefined,
    formData: FormData
) {
    const email = formData.get("email") as string;
    const password = formData.get("password") as string;

    if (!email || !password) {
        return { error: "Email dan password harus diisi!" };
    }

    const user = await prisma.user.findUnique({
        where: { email }
    });

    if (!user) {
        return {
            error: "Email belum terdaftar silahkan register"
        };
    }

    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
        return { error: "Password salah!" };
    }

    const sessionPayLoad = JSON.stringify({
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        loginAt: new Date().toISOString(),
    });

    const cookieStore = await cookies();

    cookieStore.set("praktikum_session", sessionPayLoad, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: 60 * 60 * 24,
        path: "/"
    });

    redirect("/dashboard");
}

export async function logoutAction() {
    const cookieStore = await cookies();

    cookieStore.delete("praktikum_session");

    redirect("/login");
}
